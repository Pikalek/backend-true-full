import { Request, Response } from 'express';
import bcrypt from 'bcrypt';
import crypto from 'crypto';
import prisma from '../db.js';
import { UserRole } from '@prisma/client';

const normalizePhone = (p: string): string | null => {
  if (!p) return null;
  const cleaned = p.replace(/\D/g, '');
  const normalized =
    cleaned.startsWith('8') && cleaned.length === 11
      ? '7' + cleaned.substring(1)
      : cleaned;
  return normalized.length >= 10 && normalized.length <= 15 ? normalized : null;
};

const TWO_FACTOR_METHODS = ['sms', 'app', 'backup'] as const;
type TwoFactorMethod = (typeof TWO_FACTOR_METHODS)[number];

const isValidTwoFactorMethod = (method: any): method is TwoFactorMethod =>
  TWO_FACTOR_METHODS.includes(method);

const createSession = async (userId: string, deviceName: string) => {
  const rawToken = crypto.randomBytes(32).toString('hex');
  const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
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
      },
    });

    // Приоритет: deviceName из тела -> заголовок -> дефолт
    const ua =
      deviceName ||
      (req.headers['user-agent'] as string) ||
      'Неизвестное устройство';
    const token = await createSession(user.id, ua);
    res.status(201).json({ token, user });
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера' });
  }
};

export const login = async (req: Request, res: Response): Promise<void> => {
  try {
    const { login, password, deviceName } = req.body;
    const normalized = normalizePhone(login) || login;
    const user = await prisma.user.findFirst({
      where: { OR: [{ phone: normalized }, { email: login }] },
    });

    if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
      res.status(401).json({ error: 'Неверные данные' });
      return;
    }

    const ua =
      deviceName ||
      (req.headers['user-agent'] as string) ||
      'Неизвестное устройство';
    const token = await createSession(user.id, ua);
    res.status(200).json({ token, user });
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
    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
    const session = await prisma.session.findFirst({
      where: { token: tokenHash },
      include: { user: true },
    });
    if (!session) {
      res.status(401).json({ error: 'Сессия не найдена' });
      return;
    }
    res.status(200).json(session.user);
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера' });
  }
};

const getSession = async (req: Request) => {
  const token = extractToken(req);
  if (!token) return null;
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  return prisma.session.findFirst({ where: { token: tokenHash } });
};

const getSessionUser = async (req: Request) => {
  const session = await getSession(req);
  if (!session) return null;
  return prisma.user.findUnique({ where: { id: session.userId } });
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

    const { enabled, method, confirmed, code } = req.body;
    console.log('Получен запрос toggle2FA. Статус confirmed:', confirmed);

    if (enabled) {
      if (!isValidTwoFactorMethod(method)) {
        return res.status(400).json({ error: 'Неверный метод 2FA' });
      }

      if (!confirmed) {
        const generatedCode = Math.floor(100000 + Math.random() * 900000).toString();
        const expiresAt = new Date(Date.now() + 5 * 60 * 1000);

        await prisma.user.update({
          where: { id: session.userId },
          data: {
            twoFactorMethod: method,
            twoFactorCode: generatedCode,
            twoFactorExpiresAt: expiresAt,
          },
        });

        if (method === 'sms') {
          console.log(`[SMS-MOCK] Код для 2FA (${method}): ${generatedCode}`);
        } else if (method === 'app') {
          console.log(`[APP-MOCK] Код для 2FA (${method}): ${generatedCode}`);
        } else {
          console.log(`[BACKUP-MOCK] Код для 2FA (${method}): ${generatedCode}`);
        }

        return res.status(400).json({ error: 'Подтвердите включение 2FA' });
      }

      if (typeof code !== 'string' || code.trim().length === 0) {
        return res.status(400).json({ error: 'Введите код подтверждения 2FA' });
      }

      const user = await prisma.user.findUnique({
        where: { id: session.userId },
      });

      if (
        !user ||
        user.twoFactorMethod !== method ||
        user.twoFactorCode !== code ||
        !user.twoFactorExpiresAt ||
        new Date() > user.twoFactorExpiresAt
      ) {
        return res.status(400).json({ error: 'Неверный или просроченный код' });
      }

      const updatedUser = await prisma.user.update({
        where: { id: user.id },
        data: {
          twoFactorEnabled: true,
          twoFactorMethod: method,
          twoFactorCode: null,
          twoFactorExpiresAt: null,
        },
      });

      return res.status(200).json({ message: '2FA успешно активирована', user: updatedUser });
    }

    const updatedUser = await prisma.user.update({
      where: { id: session.userId },
      data: {
        twoFactorEnabled: false,
        twoFactorMethod: null,
        twoFactorCode: null,
        twoFactorExpiresAt: null,
      },
    });

    return res.status(200).json({ message: '2FA отключено', user: updatedUser });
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
    res.json({
      twoFactorEnabled: user.twoFactorEnabled,
      twoFactorMethod: user.twoFactorMethod,
    });
  } catch (error) {
    res.status(500).json({ error: 'Ошибка статуса 2FA' });
  }
};

export const requestTwoFactor = async (
  req: Request,
  res: Response,
): Promise<void> => {
  try {
    const { method } = req.body;
    if (!isValidTwoFactorMethod(method)) {
      res.status(400).json({ error: 'Неверный метод 2FA' });
      return;
    }

    const session = await getSession(req);
    if (!session) {
      res.status(401).json({ error: 'Сессия не найдена' });
      return;
    }

    const code = Math.floor(100000 + Math.random() * 900000).toString();
    const expiresAt = new Date(Date.now() + 5 * 60 * 1000);

    await prisma.user.update({
      where: { id: session.userId },
      data: {
        twoFactorMethod: method,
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

    if (!code || !method) {
      return res.status(400).json({ error: 'Недостаточно данных' });
    }
    if (typeof code !== 'string' || typeof method !== 'string') {
      return res.status(400).json({ error: 'Неверные данные для верификации' });
    }

    const session = await getSession(req);
    if (!session) {
      return res.status(401).json({ error: 'Сессия не найдена' });
    }

    const user = await prisma.user.findUnique({
      where: { id: session.userId },
    });

    if (
      !user ||
      user.twoFactorMethod !== method ||
      user.twoFactorCode !== code ||
      !user.twoFactorExpiresAt ||
      new Date() > user.twoFactorExpiresAt
    ) {
      return res.status(400).json({ error: 'Неверный или просроченный код' });
    }

    await prisma.user.update({
      where: { id: user.id },
      data: {
        twoFactorEnabled: true,
        twoFactorCode: null,
        twoFactorExpiresAt: null,
      },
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

export const verifySmsCode = async (
  req: Request,
  res: Response,
): Promise<Response> => {
  req.body.method = 'sms';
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

    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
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

    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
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
    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');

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
