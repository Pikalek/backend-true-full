import { Request, Response } from 'express';
import bcrypt from 'bcrypt';
import nodeCrypto from 'crypto';
import prisma from '../db.js';
import { generateSecret } from '@otplib/core';
import { verify } from '@otplib/totp';
import { generateTOTP } from '@otplib/uri';
import { base32 } from '@otplib/plugin-base32-scure';
import { crypto } from '@otplib/plugin-crypto-noble';
import qrcode from 'qrcode';
import { UserRole } from '@prisma/client';
import { decrypt, encrypt } from '../utils/crypto.js';
import { writeAuditLog } from '../utils/audit.js';

const normalizePhone = (p: string): string | null => {
  if (!p) return null;
  const cleaned = p.replace(/\D/g, '');
  const normalized =
    cleaned.startsWith('8') && cleaned.length === 11
      ? '7' + cleaned.substring(1)
      : cleaned;
  return normalized.length >= 10 && normalized.length <= 15 ? normalized : null;
};

type UserWithEncryptedSensitiveData = {
  innEncrypted?: string | null;
  passportDataEncrypted?: string | null;
  [key: string]: unknown;
};

class IdentityValidationError extends Error {}

const normalizeInnForEncryption = (value: unknown): string => {
  if (typeof value !== 'string') {
    throw new IdentityValidationError('inn must be a string');
  }

  const inn = value.replace(/\D/g, '');
  if (inn.length !== 12) {
    throw new IdentityValidationError('inn must contain exactly 12 digits');
  }

  return inn;
};

const normalizePassportDataForEncryption = (value: unknown): string => {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new IdentityValidationError('passportData must be a non-empty string');
  }

  const passportData = value.trim();
  const dataUrlMatch = passportData.match(/^data:([^;,]+);base64,(.+)$/s);

  if (!dataUrlMatch) {
    return passportData;
  }

  const base64Payload = dataUrlMatch[2];
  if (!base64Payload) {
    throw new IdentityValidationError('passportData base64 payload is empty');
  }

  const decoded = Buffer.from(base64Payload, 'base64');
  if (decoded.length === 0) {
    throw new IdentityValidationError('passportData base64 payload is invalid');
  }

  return passportData;
};

const encryptSensitiveProfileData = (
  payload: Record<string, unknown>,
): Record<string, string | null> => {
  const data: Record<string, string | null> = {};

  if (Object.prototype.hasOwnProperty.call(payload, 'inn')) {
    data.innEncrypted = encrypt(normalizeInnForEncryption(payload.inn));
  }

  if (Object.prototype.hasOwnProperty.call(payload, 'passportData')) {
    data.passportDataEncrypted = encrypt(
      normalizePassportDataForEncryption(payload.passportData),
    );
  }

  return data;
};

const decryptSensitiveProfileData = <T extends UserWithEncryptedSensitiveData>(
  user: T,
) => {
  const { innEncrypted, passportDataEncrypted, ...publicUser } = user;

  return {
    ...publicUser,
    inn: decrypt(innEncrypted),
    passportData: decrypt(passportDataEncrypted),
  };
};

const TWO_FACTOR_METHODS = ['sms', 'totp', 'backup'] as const;
type TwoFactorMethod = (typeof TWO_FACTOR_METHODS)[number];

type MaybeTwoFactorMethod = string | undefined | null;

const normalizeMfaMethod = (method: any): TwoFactorMethod | null => {
  if (typeof method !== 'string') return null;
  const normalized = method === 'app' ? 'totp' : method;
  return TWO_FACTOR_METHODS.includes(normalized as TwoFactorMethod)
    ? (normalized as TwoFactorMethod)
    : null;
};

const isValidTwoFactorMethod = (method: any): method is TwoFactorMethod =>
  normalizeMfaMethod(method) !== null;

const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_ATTEMPTS = 5;
const LOGIN_BLOCK_MS = 15 * 60 * 1000;
const TWO_FACTOR_WINDOW_MS = 10 * 60 * 1000;
const TWO_FACTOR_MAX_ATTEMPTS = 6;
const TWO_FACTOR_BLOCK_MS = 10 * 60 * 1000;

type AttemptBucket = {
  count: number;
  resetAt: number;
  blockedUntil?: number;
};

const loginAttempts = new Map<string, AttemptBucket>();
const twoFactorAttempts = new Map<string, AttemptBucket>();
const ipAttempts = new Map<string, AttemptBucket>();

const getAttemptState = (
  bucketMap: Map<string, AttemptBucket>,
  key: string,
  windowMs: number,
): AttemptBucket => {
  const now = Date.now();
  const existing = bucketMap.get(key);
  if (!existing || existing.resetAt <= now) {
    const fresh = { count: 0, resetAt: now + windowMs };
    bucketMap.set(key, fresh);
    return fresh;
  }
  return existing;
};

const isBlocked = (bucket: AttemptBucket): boolean =>
  typeof bucket.blockedUntil === 'number' && bucket.blockedUntil > Date.now();

const registerAttempt = (
  bucketMap: Map<string, AttemptBucket>,
  key: string,
  windowMs: number,
  maxAttempts: number,
  blockMs: number,
) => {
  const bucket = getAttemptState(bucketMap, key, windowMs);
  bucket.count += 1;
  if (bucket.count >= maxAttempts) {
    bucket.blockedUntil = Date.now() + blockMs;
    bucket.count = 0;
    bucket.resetAt = bucket.blockedUntil;
  }
  bucketMap.set(key, bucket);
  return bucket;
};

const resetAttempt = (bucketMap: Map<string, AttemptBucket>, key: string) => {
  bucketMap.delete(key);
};

const getClientIp = (req: Request): string => {
  const forwardedFor = req.headers['x-forwarded-for'];
  const firstForwarded =
    typeof forwardedFor === 'string'
      ? forwardedFor.split(',')[0]?.trim()
      : Array.isArray(forwardedFor)
        ? forwardedFor[0]?.trim()
        : '';

  return firstForwarded || req.ip || req.socket.remoteAddress || 'unknown';
};

const mergeMfaMethods = (
  existing: string[] = [],
  method: TwoFactorMethod,
): string[] => {
  return Array.from(new Set([...existing, method]));
};

const removeMfaMethod = (
  existing: string[] = [],
  method: TwoFactorMethod,
): string[] => {
  return existing.filter((item) => item !== method);
};

const resolveEnabledMethods = (user: any): string[] => {
  const methods = Array.isArray(user?.enabledMfaMethods)
    ? user.enabledMfaMethods
    : [];
  const fallbackMethods = [] as string[];

  if (methods.length === 0) {
    if (user?.isSmsEnabled) fallbackMethods.push('sms');
    if (user?.isOtpEnabled) fallbackMethods.push('totp');
    if (user?.twoFactorMethod === 'backup') fallbackMethods.push('backup');
  }

  return Array.from(new Set([...methods, ...fallbackMethods]));
};

const createSession = async (userId: string, deviceName: string) => {
  const rawToken = nodeCrypto.randomBytes(32).toString('hex');
  const tokenHash = nodeCrypto
    .createHash('sha256')
    .update(rawToken)
    .digest('hex');
  await prisma.session.create({
    data: {
      userId,
      token: tokenHash,
      deviceName: deviceName || 'Неизвестное устройство',
      expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
    },
  });
  return rawToken;
};

const extractToken = (req: Request): string => {
  const authHeader = req.headers.authorization;
  return authHeader && authHeader.startsWith('Bearer ')
    ? authHeader.split(' ')[1] || ''
    : '';
};

export const register = async (req: Request, res: Response): Promise<void> => {
  try {
    const { phone, password, fullName, role, email, deviceName } = req.body;
    const cleanPhone = normalizePhone(phone);
    if (!cleanPhone || !password || password.length < 8 || !fullName) {
      res.status(400).json({ error: 'Некорректные данные' });
      return;
    }
    const existing = await prisma.user.findUnique({
      where: { phone: cleanPhone },
    });
    if (existing) {
      res.status(400).json({ error: 'Телефон уже занят' });
      return;
    }

    const passwordHash = await bcrypt.hash(password, 10);
    const user = await prisma.user.create({
      data: {
        phone: cleanPhone,
        email: email || null,
        passwordHash,
        fullName,
        role: role || UserRole.client,
        ...encryptSensitiveProfileData(req.body),
      },
    });

    // Приоритет: deviceName из тела -> заголовок -> дефолт
    const ua =
      deviceName ||
      (req.headers['user-agent'] as string) ||
      'Неизвестное устройство';
    const token = await createSession(user.id, ua);
    void writeAuditLog({
      actorId: user.id,
      action: 'auth.register',
      entityType: 'user',
      entityId: user.id,
      meta: { phone: cleanPhone, email: email || null },
    });
    res.status(201).json({ token, user: decryptSensitiveProfileData(user) });
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера' });
  }
};

export const login = async (req: Request, res: Response): Promise<void> => {
  try {
    const { login, password, deviceName } = req.body;
    const normalized = normalizePhone(login) || login;
    const loginKey = `login:${String(normalized || '').toLowerCase()}`;
    const ipKey = `ip:${getClientIp(req)}`;
    const loginBucket = getAttemptState(
      loginAttempts,
      loginKey,
      LOGIN_WINDOW_MS,
    );
    const ipBucket = getAttemptState(ipAttempts, ipKey, LOGIN_WINDOW_MS);
    if (isBlocked(loginBucket)) {
      res.status(429).json({
        error: 'Слишком много попыток. Повторите позже.',
      });
      return;
    }
    if (isBlocked(ipBucket)) {
      res.status(429).json({
        error: 'Слишком много попыток с вашего IP. Повторите позже.',
      });
      return;
    }
    const user = await prisma.user.findFirst({
      where: { OR: [{ phone: normalized }, { email: login }] },
    });

    if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
      registerAttempt(
        loginAttempts,
        loginKey,
        LOGIN_WINDOW_MS,
        LOGIN_MAX_ATTEMPTS,
        LOGIN_BLOCK_MS,
      );
      registerAttempt(
        ipAttempts,
        ipKey,
        LOGIN_WINDOW_MS,
        LOGIN_MAX_ATTEMPTS * 2,
        LOGIN_BLOCK_MS,
      );
      res.status(401).json({ error: 'Неверные данные' });
      return;
    }

    resetAttempt(loginAttempts, loginKey);
    resetAttempt(ipAttempts, ipKey);

    const ua =
      deviceName ||
      (req.headers['user-agent'] as string) ||
      'Неизвестное устройство';
    const token = await createSession(user.id, ua);
    const availableMethods = resolveEnabledMethods(user);
    const preferredMethod = availableMethods.includes(
      user.twoFactorMethod || '',
    )
      ? user.twoFactorMethod
      : availableMethods[0] || null;
    const { passwordHash: _passwordHash, ...safeUser } = decryptSensitiveProfileData(user) as any;

    res.status(200).json({
      token,
      user: safeUser,
      availableMethods,
      preferredMethod,
    });
    void writeAuditLog({
      actorId: user.id,
      action: 'auth.login',
      entityType: 'session',
      entityId: user.id,
      meta: { deviceName: ua },
    });
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера' });
  }
};

// ... остальные методы (getMe, toggle2FA, getSessions, deleteSession) остаются без изменений
export const getMe = async (req: Request, res: Response): Promise<void> => {
  try {
    const token = extractToken(req);
    if (!token) {
      res.status(401).json({ error: 'Нет доступа' });
      return;
    }
    const tokenHash = nodeCrypto
      .createHash('sha256')
      .update(token)
      .digest('hex');
    const session = await prisma.session.findFirst({
      where: { token: tokenHash },
      include: { user: true },
    });
    if (!session) {
      res.status(401).json({ error: 'Сессия не найдена' });
      return;
    }
    res.status(200).json(decryptSensitiveProfileData(session.user));
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера' });
  }
};

const getSession = async (req: Request) => {
  const token = extractToken(req);
  if (!token) return null;
  const tokenHash = nodeCrypto.createHash('sha256').update(token).digest('hex');
  return prisma.session.findFirst({ where: { token: tokenHash } });
};

const getSessionUser = async (req: Request) => {
  const session = await getSession(req);
  if (!session) return null;
  return prisma.user.findUnique({ where: { id: session.userId } });
};

const formatBackupCode = (): string => {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  let code = '';
  for (let i = 0; i < 8; i += 1) {
    code += chars[Math.floor(Math.random() * chars.length)];
  }
  return `${code.slice(0, 4)}-${code.slice(4)}`;
};

const generateBackupCodes = async (userId: string): Promise<string[]> => {
  const codes = Array.from({ length: 8 }, () => formatBackupCode());

  await prisma.backupCode.deleteMany({ where: { userId } });

  const hashedCodes = await Promise.all(
    codes.map(async (code) => ({
      codeHash: await bcrypt.hash(code, 10),
      userId,
    })),
  );

  await prisma.backupCode.createMany({ data: hashedCodes });
  return codes;
};

const hasUnusedBackupCodes = async (userId: string): Promise<boolean> => {
  const count = await prisma.backupCode.count({
    where: { userId, isUsed: false },
  });
  return count > 0;
};


export const generateBackupCodesRoute = async (
  req: Request,
  res: Response,
): Promise<Response> => {
  try {
    const user = await getSessionUser(req);
    if (!user) {
      return res.status(401).json({ error: 'Сессия не найдена' });
    }

    const { currentPassword } = req.body;
    if (typeof currentPassword !== 'string' || currentPassword.trim().length === 0) {
      return res.status(400).json({ error: 'Требуется пароль' });
    }

    const passwordMatch = await bcrypt.compare(currentPassword, user.passwordHash);
    if (!passwordMatch) {
      return res
        .status(401)
        .json({ error: 'Неверный пароль для подтверждения операции' });
    }

    const codes = await generateBackupCodes(user.id);
    const currentMethods = user.enabledMfaMethods ?? [];
    const enabledMethods = mergeMfaMethods(currentMethods, 'backup');
    await prisma.user.update({
      where: { id: user.id },
      data: {
        enabledMfaMethods: enabledMethods,
        twoFactorEnabled: true,
        twoFactorMethod: 'backup',
        twoFactorCode: null,
        twoFactorExpiresAt: null,
      },
    });

    void writeAuditLog({
      actorId: user.id,
      action: '2fa.backup.generate',
      entityType: 'user',
      entityId: user.id,
      meta: { count: codes.length },
    });
    return res.status(200).json({ codes });
  } catch (error) {
    console.error('Ошибка generateBackupCodesRoute:', error);
    return res.status(500).json({ error: 'Ошибка генерации резервных кодов' });
  }
};

export const backupCodesStatus = async (
  req: Request,
  res: Response,
): Promise<Response> => {
  try {
    const user = await getSessionUser(req);
    if (!user) {
      return res.status(401).json({ error: 'Сессия не найдена' });
    }

    const count = await prisma.backupCode.count({
      where: { userId: user.id, isUsed: false },
    });

    return res.status(200).json({ hasExistingCodes: count > 0 });
  } catch (error) {
    console.error('Ошибка backupCodesStatus:', error);
    return res.status(500).json({ error: 'Ошибка проверки резервных кодов' });
  }
};
export const updateProfile = async (req: Request, res: Response): Promise<void> => {
  try {
    const { avatarUrl } = req.body;
    const hasInn = typeof req.body.inn === 'string' && req.body.inn.trim().length > 0;
    const hasPassportData =
      typeof req.body.passportData === 'string' &&
      req.body.passportData.trim().length > 0;
    const session = await getSession(req);
    
    if (!session) {
      res.status(401).json({ error: 'Сессия не найдена' });
      return;
    }

    let encryptedSensitiveData: Record<string, string | null>;
    try {
      encryptedSensitiveData = encryptSensitiveProfileData(req.body);
    } catch (error) {
      console.error('Identity encryption failed:', {
        innType: typeof req.body.inn,
        passportDataType: typeof req.body.passportData,
        passportDataLength:
          typeof req.body.passportData === 'string'
            ? req.body.passportData.length
            : null,
      });
      console.error(error);

      if (error instanceof IdentityValidationError) {
        res.status(400).json({ error: error.message });
        return;
      }

      res.status(500).json({ error: 'Ошибка шифрования документов' });
      return;
    }

    const updateData = {
      avatarUrl,
      ...encryptedSensitiveData,
      ...(hasInn && hasPassportData ? { isDocumentsVerified: true } : {}),
    };

    const updatedUser = await prisma.user.update({
      where: { id: session.userId },
      data: updateData,
    });

    res.status(200).json(decryptSensitiveProfileData(updatedUser));
  } catch (error) {
    console.error('Ошибка обновления профиля:', error);
    res.status(500).json({ error: 'Ошибка сервера' });
  }
};

export const changePassword = async (
  req: Request,
  res: Response,
): Promise<Response> => {
  try {
    const user = await getSessionUser(req);
    if (!user) {
      return res.status(401).json({ error: 'Сессия не найдена' });
    }

    const { currentPassword, newPassword } = req.body;
    if (
      typeof currentPassword !== 'string' ||
      currentPassword.trim().length === 0 ||
      typeof newPassword !== 'string' ||
      newPassword.trim().length < 8
    ) {
      return res.status(400).json({ error: 'Некорректные данные' });
    }

    const passwordMatch = await bcrypt.compare(currentPassword, user.passwordHash);
    if (!passwordMatch) {
      return res
        .status(401)
        .json({ error: 'Неверный пароль для подтверждения операции' });
    }

    const passwordHash = await bcrypt.hash(newPassword, 10);
    await prisma.user.update({
      where: { id: user.id },
      data: { passwordHash },
    });

    void writeAuditLog({
      actorId: user.id,
      action: 'auth.password.change',
      entityType: 'user',
      entityId: user.id,
    });

    return res.status(200).json({ success: true });
  } catch (error) {
    console.error('Ошибка changePassword:', error);
    return res.status(500).json({ error: 'Ошибка сервера' });
  }
};
export const getAvailableMfaMethods = async (
  req: Request,
  res: Response,
): Promise<Response> => {
  try {
    const user = await getSessionUser(req);
    if (!user) {
      return res.status(401).json({ error: 'Сессия не найдена' });
    }

    const availableMethods = resolveEnabledMethods(user);
    const preferredMethod = availableMethods.includes(
      user.twoFactorMethod || '',
    )
      ? user.twoFactorMethod
      : availableMethods[0] || null;

    return res.status(200).json({ availableMethods, preferredMethod });
  } catch (error) {
    console.error('Ошибка getAvailableMfaMethods:', error);
    return res.status(500).json({ error: 'Ошибка получения методов 2FA' });
  }
};

export const resetBackupCodes = async (
  req: Request,
  res: Response,
): Promise<Response> => {
  try {
    const { password, currentPassword } = req.body;
    const passwordToCheck = currentPassword ?? password;
    if (!passwordToCheck || typeof passwordToCheck !== 'string') {
      return res.status(400).json({ error: 'Требуется пароль' });
    }

    const user = await getSessionUser(req);
    if (!user) {
      return res.status(401).json({ error: 'Сессия не найдена' });
    }

    const isMatch = await bcrypt.compare(passwordToCheck, user.passwordHash);
    if (!isMatch) {
      return res.status(403).json({ error: 'Неверный пароль' });
    }

    await prisma.backupCode.deleteMany({ where: { userId: user.id } });
    void writeAuditLog({
      actorId: user.id,
      action: '2fa.backup.reset',
      entityType: 'user',
      entityId: user.id,
    });
    return res.status(200).json({ message: 'Резервные коды сброшены' });
  } catch (error) {
    console.error('Ошибка resetBackupCodes:', error);
    return res.status(500).json({ error: 'Ошибка сброса резервных кодов' });
  }
};

export const verifyBackupCode = async (
  req: Request,
  res: Response,
): Promise<Response> => {
  try {
    const { code } = req.body;
    if (!code || typeof code !== 'string') {
      return res.status(400).json({ error: 'Введите резервный код' });
    }

    const user = await getSessionUser(req);
    if (!user) {
      return res.status(401).json({ error: 'Сессия не найдена' });
    }

    const backupCodes = await prisma.backupCode.findMany({
      where: { userId: user.id, isUsed: false },
    });

    for (const backupCode of backupCodes) {
      if (await bcrypt.compare(code, backupCode.codeHash)) {
        await prisma.backupCode.update({
          where: { id: backupCode.id },
          data: { isUsed: true },
        });

        void writeAuditLog({
          actorId: user.id,
          action: '2fa.backup.verify',
          entityType: 'user',
          entityId: user.id,
          meta: { backupCodeId: backupCode.id },
        });
        return res.status(200).json({ message: 'Резервный код принят' });
      }
    }

    return res
      .status(400)
      .json({ error: 'Неверный или уже использованный резервный код' });
  } catch (error) {
    console.error('Ошибка verifyBackupCode:', error);
    return res.status(500).json({ error: 'Ошибка проверки резервного кода' });
  }
};

export const toggle2FA = async (
  req: Request,
  res: Response,
): Promise<Response> => {
  try {
    const session = await getSession(req);
    if (!session) {
      return res.status(401).json({ error: 'Сессия не найдена' });
    }

    const { enabled, action, method, confirmed, code, currentPassword } = req.body;
    const normalizedMethod = normalizeMfaMethod(method);
    if (!normalizedMethod) {
      return res.status(400).json({ error: 'Неверный метод 2FA' });
    }

    const user = await prisma.user.findUnique({
      where: { id: session.userId },
    });

    if (!user) {
      return res.status(401).json({ error: 'Пользователь не найден' });
    }

    if (typeof currentPassword !== 'string' || currentPassword.trim().length === 0) {
      return res.status(400).json({ error: 'Требуется пароль' });
    }

    const passwordMatch = await bcrypt.compare(currentPassword, user.passwordHash);
    if (!passwordMatch) {
      return res
        .status(401)
        .json({ error: 'Неверный пароль для подтверждения операции' });
    }

    const isEnableAction =
      typeof action === 'string'
        ? action === 'enable'
        : Boolean(enabled);

    if (isEnableAction) {
      if (!confirmed) {
        const generatedCode = Math.floor(
          100000 + Math.random() * 900000,
        ).toString();
        const expiresAt = new Date(Date.now() + 5 * 60 * 1000);

        await prisma.user.update({
          where: { id: session.userId },
          data: {
            twoFactorMethod: normalizedMethod,
            twoFactorCode: generatedCode,
            twoFactorExpiresAt: expiresAt,
          },
        });

        if (normalizedMethod === 'sms') {
          console.log(
            `[SMS-MOCK] Код для 2FA (${normalizedMethod}): ${generatedCode}`,
          );
        } else if (normalizedMethod === 'totp') {
          console.log(
            `[TOTP-MOCK] Код для 2FA (${normalizedMethod}): ${generatedCode}`,
          );
        } else {
          console.log(
            `[BACKUP-MOCK] Код для 2FA (${normalizedMethod}): ${generatedCode}`,
          );
        }

        return res.status(400).json({ error: 'Подтвердите включение 2FA' });
      }

      if (typeof code !== 'string' || code.trim().length === 0) {
        return res.status(400).json({ error: 'Введите код подтверждения 2FA' });
      }

      if (
        !user ||
        user.twoFactorMethod !== normalizedMethod ||
        user.twoFactorCode !== code ||
        !user.twoFactorExpiresAt ||
        new Date() > user.twoFactorExpiresAt
      ) {
        return res.status(400).json({ error: 'Неверный или просроченный код' });
      }

      const enabledMethods = mergeMfaMethods(
        user.enabledMfaMethods ?? [],
        normalizedMethod,
      );
      const updateData: any = {
        twoFactorEnabled: enabledMethods.length > 0,
        enabledMfaMethods: enabledMethods,
        twoFactorMethod: normalizedMethod,
        twoFactorCode: null,
        twoFactorExpiresAt: null,
      };

      if (normalizedMethod === 'sms') updateData.isSmsEnabled = true;
      if (normalizedMethod === 'totp') updateData.isOtpEnabled = true;

      const updatedUser = await prisma.user.update({
        where: { id: user.id },
        data: updateData,
      });

      return res
        .status(200)
        .json({ message: '2FA успешно активирована', user: updatedUser });
    }

    const enabledMethods = removeMfaMethod(
      user.enabledMfaMethods ?? [],
      normalizedMethod,
    );
    const updateData: any = {
      enabledMfaMethods: enabledMethods,
      isSmsEnabled: normalizedMethod === 'sms' ? false : user.isSmsEnabled,
      isOtpEnabled: normalizedMethod === 'totp' ? false : user.isOtpEnabled,
    };

    if (enabledMethods.length === 0) {
      updateData.twoFactorEnabled = false;
      updateData.twoFactorMethod = null;
      updateData.twoFactorCode = null;
      updateData.twoFactorExpiresAt = null;
      if (normalizedMethod === 'backup') {
        await prisma.backupCode.deleteMany({ where: { userId: user.id } });
      }
    } else if (user.twoFactorMethod === normalizedMethod) {
      updateData.twoFactorMethod = enabledMethods[0];
    }

    const updatedUser = await prisma.user.update({
      where: { id: user.id },
      data: updateData,
    });

    return res
      .status(200)
      .json({ message: '2FA метод отключен', user: updatedUser });
  } catch (error) {
    console.error('Ошибка toggle2FA:', error);
    return res.status(500).json({ error: 'Ошибка 2FA' });
  }
};

export const get2FAStatus = async (
  req: Request,
  res: Response,
): Promise<void> => {
  try {
    const user = await getSessionUser(req);
    if (!user) {
      res.status(401).json({ error: 'Нет доступа' });
      return;
    }
    const enabledMethods = resolveEnabledMethods(user);
    res.json({
      twoFactorEnabled: enabledMethods.length > 0,
      twoFactorMethod: user.twoFactorMethod,
      availableMethods: enabledMethods,
      preferredMethod: enabledMethods.includes(user.twoFactorMethod ?? '')
        ? user.twoFactorMethod
        : enabledMethods[0] || null,
      isSmsEnabled: user.isSmsEnabled,
      isOtpEnabled: user.isOtpEnabled,
      enabledMfaMethods: enabledMethods,
    });
  } catch (error) {
    res.status(500).json({ error: 'Ошибка статуса 2FA' });
  }
};

export const generateOtpSetup = async (
  req: Request,
  res: Response,
): Promise<Response> => {
  try {
    const user = await getSessionUser(req);
    if (!user) {
      return res.status(401).json({ error: 'Сессия не найдена' });
    }

    const { currentPassword } = req.body;
    if (typeof currentPassword !== 'string' || currentPassword.trim().length === 0) {
      return res.status(400).json({ error: 'Требуется пароль' });
    }

    const passwordMatch = await bcrypt.compare(currentPassword, user.passwordHash);
    if (!passwordMatch) {
      return res
        .status(401)
        .json({ error: 'Неверный пароль для подтверждения операции' });
    }

    const secret = generateSecret({ crypto, base32 });
    const label = user.email || user.phone || user.id;
    const otpAuthUrl = generateTOTP({ issuer: 'SafeService', label, secret });
    const qrCodeUrl = await qrcode.toDataURL(otpAuthUrl);

    await prisma.user.update({
      where: { id: user.id },
      data: {
        otpSecret: secret,
        isOtpEnabled: false,
      },
    });

    void writeAuditLog({
      actorId: user.id,
      action: '2fa.totp.setup',
      entityType: 'user',
      entityId: user.id,
    });
    return res.status(200).json({ qrCodeUrl });
  } catch (error) {
    console.error('Ошибка generateOtpSetup:', error);
    return res.status(500).json({ error: 'Ошибка создания QR-кода для 2FA' });
  }
};

export const verifyOtpToken = async (
  req: Request,
  res: Response,
): Promise<Response> => {
  try {
    const { token } = req.body;
    if (!token || typeof token !== 'string') {
      return res.status(400).json({ error: 'Введите 6-значный код' });
    }

    const user = await getSessionUser(req);
    if (!user) {
      return res.status(401).json({ error: 'Сессия не найдена' });
    }
    if (!user.otpSecret) {
      return res
        .status(400)
        .json({ error: 'Секрет 2FA не найден. Сначала создайте QR-код.' });
    }

    const verification = await verify({
      token,
      secret: user.otpSecret,
      crypto,
      base32,
    });
    if (!verification.valid) {
      return res.status(400).json({ error: 'Неверный код 2FA' });
    }

    const enabledMethods = mergeMfaMethods(
      user.enabledMfaMethods ?? [],
      'totp',
    );
    const updatedUser = await prisma.user.update({
      where: { id: user.id },
      data: {
        isOtpEnabled: true,
        enabledMfaMethods: enabledMethods,
        twoFactorEnabled: true,
        twoFactorMethod: 'totp',
      },
    });

    void writeAuditLog({
      actorId: user.id,
      action: '2fa.totp.verify',
      entityType: 'user',
      entityId: user.id,
    });
    return res
      .status(200)
      .json({ message: 'TOTP успешно активирован', user: updatedUser });
  } catch (error) {
    console.error('Ошибка verifyOtpToken:', error);
    return res.status(500).json({ error: 'Ошибка верификации 2FA' });
  }
};

export const requestTwoFactor = async (
  req: Request,
  res: Response,
): Promise<void> => {
  try {
    const { method } = req.body;
    const normalizedMethod = normalizeMfaMethod(method);
    if (!normalizedMethod) {
      res.status(400).json({ error: 'Неверный метод 2FA' });
      return;
    }

    const session = await getSession(req);
    if (!session) {
      res.status(401).json({ error: 'Сессия не найдена' });
      return;
    }

    if (normalizedMethod === 'totp') {
      void writeAuditLog({
        actorId: session.userId,
        action: '2fa.totp.challenge',
        entityType: 'user',
        entityId: session.userId,
      });
      const user = await prisma.user.findUnique({
        where: { id: session.userId },
      });

      if (!user?.otpSecret) {
        res.status(400).json({ error: 'TOTP secret not found' });
        return;
      }

      res.json({
        message: 'TOTP challenge is ready',
        method: normalizedMethod,
      });
      return;
    }

    const code = Math.floor(100000 + Math.random() * 900000).toString();
    const expiresAt = new Date(Date.now() + 5 * 60 * 1000);

    await prisma.user.update({
      where: { id: session.userId },
      data: {
        twoFactorMethod: normalizedMethod,
        twoFactorCode: code,
        twoFactorExpiresAt: expiresAt,
      },
    });

    if (method === 'sms') {
      console.log(`[SMS-MOCK] Код для 2FA (${method}): ${code}`);
    } else if (method === 'app') {
      console.log(`[APP-MOCK] Код для 2FA (${method}): ${code}`);
    } else {
      console.log(`[BACKUP-MOCK] Код для 2FA (${method}): ${code}`);
    }

    res.json({
      message: 'Код подтверждения отправлен в консоль сервера',
      method,
    });
  } catch (error) {
    res.status(500).json({ error: 'Ошибка при запросе 2FA' });
  }
};

export const verifyTwoFactorCode = async (
  req: Request,
  res: Response,
): Promise<Response> => {
  try {
    console.log('Получено на сервере:', req.body);
    const { code, method } = req.body;
    const normalizedMethod = normalizeMfaMethod(method);

    if (!code || !normalizedMethod) {
      return res.status(400).json({ error: 'Недостаточно данных' });
    }
    if (typeof code !== 'string') {
      return res.status(400).json({ error: 'Неверные данные для верификации' });
    }

    const session = await getSession(req);
    if (!session) {
      return res.status(401).json({ error: 'Сессия не найдена' });
    }

    const user = await prisma.user.findUnique({
      where: { id: session.userId },
    });

    if (!user) {
      return res.status(401).json({ error: 'Пользователь не найден' });
    }

    const twoFactorKey = `2fa:${user.id}:${normalizedMethod}`;
    const ipKey = `ip:${getClientIp(req)}:2fa:${normalizedMethod}`;
    const twoFactorBucket = getAttemptState(
      twoFactorAttempts,
      twoFactorKey,
      TWO_FACTOR_WINDOW_MS,
    );
    const ipBucket = getAttemptState(
      ipAttempts,
      ipKey,
      TWO_FACTOR_WINDOW_MS,
    );
    if (isBlocked(twoFactorBucket)) {
      return res.status(429).json({
        error: 'Слишком много попыток. Повторите позже.',
      });
    }
    if (isBlocked(ipBucket)) {
      return res.status(429).json({
        error: 'Слишком много попыток с вашего IP. Повторите позже.',
      });
    }

    if (normalizedMethod === 'totp') {
      if (!user.otpSecret) {
        return res.status(400).json({ error: 'TOTP secret not found' });
      }

      const isValid = verify({
        token: code.trim(),
        secret: user.otpSecret,
        crypto,
        base32,
      });

      if (!isValid) {
        registerAttempt(
          twoFactorAttempts,
          twoFactorKey,
          TWO_FACTOR_WINDOW_MS,
          TWO_FACTOR_MAX_ATTEMPTS,
          TWO_FACTOR_BLOCK_MS,
        );
        registerAttempt(
          ipAttempts,
          ipKey,
          TWO_FACTOR_WINDOW_MS,
          TWO_FACTOR_MAX_ATTEMPTS * 2,
          TWO_FACTOR_BLOCK_MS,
        );
        return res.status(400).json({ error: 'Неверный TOTP-код' });
      }

      resetAttempt(twoFactorAttempts, twoFactorKey);
      resetAttempt(ipAttempts, ipKey);

      const enabledMethods = mergeMfaMethods(
        user.enabledMfaMethods ?? [],
        'totp',
      );

      await prisma.user.update({
        where: { id: user.id },
        data: {
          twoFactorEnabled: true,
          enabledMfaMethods: enabledMethods,
          isOtpEnabled: true,
          twoFactorMethod: 'totp',
          twoFactorCode: null,
          twoFactorExpiresAt: null,
        },
      });

      void writeAuditLog({
        actorId: user.id,
        action: '2fa.totp.verify',
        entityType: 'user',
        entityId: user.id,
      });
      return res.status(200).json({ message: 'TOTP успешно подтвержден' });
    }

    if (
      user.twoFactorMethod !== normalizedMethod ||
      user.twoFactorCode !== code ||
      !user.twoFactorExpiresAt ||
      new Date() > user.twoFactorExpiresAt
    ) {
      registerAttempt(
        twoFactorAttempts,
        twoFactorKey,
        TWO_FACTOR_WINDOW_MS,
        TWO_FACTOR_MAX_ATTEMPTS,
        TWO_FACTOR_BLOCK_MS,
      );
      registerAttempt(
        ipAttempts,
        ipKey,
        TWO_FACTOR_WINDOW_MS,
        TWO_FACTOR_MAX_ATTEMPTS * 2,
        TWO_FACTOR_BLOCK_MS,
      );
      return res.status(400).json({ error: 'Неверный или просроченный код' });
    }

    resetAttempt(twoFactorAttempts, twoFactorKey);
    resetAttempt(ipAttempts, ipKey);

    const enabledMethods = mergeMfaMethods(
      user.enabledMfaMethods ?? [],
      normalizedMethod,
    );
    await prisma.user.update({
      where: { id: user.id },
      data: {
        twoFactorEnabled: true,
        enabledMfaMethods: enabledMethods,
        twoFactorCode: null,
        twoFactorExpiresAt: null,
        isSmsEnabled: normalizedMethod === 'sms' ? true : user.isSmsEnabled,
        isOtpEnabled: user.isOtpEnabled,
      },
    });

    void writeAuditLog({
      actorId: user.id,
      action: '2fa.sms.verify',
      entityType: 'user',
      entityId: user.id,
    });
    return res.status(200).json({ message: '2FA успешно активирована' });
  } catch (error) {
    console.error('Ошибка verifyTwoFactorCode:', error);
    return res.status(500).json({ error: 'Ошибка верификации 2FA' });
  }
};

export const requestSmsCode = async (
  req: Request,
  res: Response,
): Promise<void> => {
  req.body.method = 'sms';
  return requestTwoFactor(req, res);
};

export const requestTotpCode = async (
  req: Request,
  res: Response,
): Promise<void> => {
  req.body.method = 'totp';
  return requestTwoFactor(req, res);
};

export const verifySmsCode = async (
  req: Request,
  res: Response,
): Promise<Response> => {
  req.body.method = 'sms';
  return verifyTwoFactorCode(req, res);
};

export const verifyTotpCode = async (
  req: Request,
  res: Response,
): Promise<Response> => {
  req.body.method = 'totp';
  return verifyTwoFactorCode(req, res);
};

export const deleteOtherSessions = async (
  req: Request,
  res: Response,
): Promise<void> => {
  try {
    const token = extractToken(req);
    if (!token) {
      res.status(401).json({ error: 'Нет доступа' });
      return;
    }

    const tokenHash = nodeCrypto
      .createHash('sha256')
      .update(token)
      .digest('hex');
    const currentSession = await prisma.session.findFirst({
      where: { token: tokenHash },
    });

    if (!currentSession) {
      res.status(401).json({ error: 'Сессия не найдена' });
      return;
    }

    // Удаляем все записи в сессиях, где userId совпадает,
    // но ID сессии НЕ равен ID текущей сессии
    await prisma.session.deleteMany({
      where: {
        userId: currentSession.userId,
        id: { not: currentSession.id },
      },
    });

    res.json({ message: 'Все остальные сессии успешно завершены' });
  } catch (error) {
    res.status(500).json({ error: 'Ошибка при удалении сессий' });
  }
};

export const getSessions = async (
  req: Request,
  res: Response,
): Promise<void> => {
  try {
    const token = extractToken(req);
    if (!token) {
      res.status(401).json({ error: 'Нет доступа' });
      return;
    }

    const tokenHash = nodeCrypto
      .createHash('sha256')
      .update(token)
      .digest('hex');
    const currentSession = await prisma.session.findFirst({
      where: { token: tokenHash },
    });

    if (!currentSession) {
      res.status(401).json({ error: 'Сессия не найдена' });
      return;
    }

    // Получаем все сессии пользователя
    const sessions = await prisma.session.findMany({
      where: { userId: currentSession.userId },
    });

    // Добавляем пометку isCurrent для текущей сессии
    const sessionsWithStatus = sessions.map((s) => ({
      ...s,
      isCurrent: s.id === currentSession.id,
    }));

    res.json(sessionsWithStatus);
  } catch (error) {
    console.error('Ошибка в getSessions:', error);
    res.status(500).json({ error: 'Ошибка сессий' });
  }
};
export const deleteSession = async (
  req: Request,
  res: Response,
): Promise<void> => {
  try {
    const sessionId = String(req.params.sessionId);
    const token = extractToken(req);
    const tokenHash = nodeCrypto
      .createHash('sha256')
      .update(token)
      .digest('hex');

    // Проверяем текущую сессию
    const currentSession = await prisma.session.findFirst({
      where: { token: tokenHash },
    });

    // Блокируем удаление своей собственной сессии
    if (currentSession && currentSession.id === sessionId) {
      res
        .status(403)
        .json({ error: 'Нельзя удалить текущую сессию через этот метод' });
      return;
    }

    await prisma.session.delete({ where: { id: sessionId } });
    res.json({ message: 'Сессия удалена' });
  } catch (error) {
    res.status(500).json({ error: 'Ошибка удаления' });
  }
};
