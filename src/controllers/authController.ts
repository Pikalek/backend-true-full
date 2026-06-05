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

// Функция для создания сессии (общая для login и register)
const createSession = async (userId: string, userAgent: string) => {
  const rawToken = crypto.randomBytes(32).toString('hex');
  const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
  await prisma.session.create({
    data: {
      userId,
      token: tokenHash,
      deviceName: userAgent || 'unknown',
      expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
    },
  });
  return rawToken;
};

export const register = async (req: Request, res: Response): Promise<void> => {
  try {
    const { phone, password, fullName, role, email } = req.body;
    const cleanPhone = normalizePhone(phone);

    if (!cleanPhone || !password || password.length < 8 || !fullName || 
        (role !== UserRole.client && role !== UserRole.provider)) {
      res.status(400).json({ error: 'Некорректные данные' });
      return;
    }

    const existing = await prisma.user.findUnique({ where: { phone: cleanPhone } });
    if (existing) {
      res.status(400).json({ error: 'Телефон уже занят' });
      return;
    }

    if (email) {
      const existingEmail = await prisma.user.findUnique({ where: { email } });
      if (existingEmail) {
        res.status(400).json({ error: 'Email уже занят' });
        return;
      }
    }

    const passwordHash = await bcrypt.hash(password, 10);
    const user = await prisma.user.create({
      data: { phone: cleanPhone, email: email || null, passwordHash, fullName, role },
    });

    // АВТОЛОГИН: сразу создаем сессию после регистрации
    const token = await createSession(user.id, req.headers['user-agent'] || 'unknown');

    res.status(201).json({
      token,
      user: { id: user.id, phone: user.phone, email: user.email, fullName: user.fullName, role: user.role },
    });
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера' });
  }
};

export const login = async (req: Request, res: Response): Promise<void> => {
  try {
    const { login, password } = req.body;
    let user;

    if (login.includes('@')) {
      user = await prisma.user.findUnique({ where: { email: login } });
    } else {
      const normalized = normalizePhone(login);
      if (!normalized) {
        res.status(400).json({ error: 'Неверный формат' });
        return;
      }
      user = await prisma.user.findUnique({ where: { phone: normalized } });
    }

    if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
      res.status(401).json({ error: 'Неверный логин или пароль' });
      return;
    }

    const token = await createSession(user.id, req.headers['user-agent'] || 'unknown');

    res.status(200).json({
      token,
      user: { id: user.id, phone: user.phone, email: user.email, fullName: user.fullName, role: user.role },
    });
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера' });
  }
};

// НОВЫЙ МЕТОД: для синхронизации профиля
export const getMe = async (req: Request, res: Response): Promise<void> => {
  try {
    const authHeader = req.headers.authorization;
    if (!authHeader?.startsWith('Bearer ')) {
      res.status(401).json({ error: 'Нет доступа' });
      return;
    }
    const token = authHeader.split(' ')[1];
    const tokenHash = crypto.createHash('sha256').update(token || '').digest('hex');

    const session = await prisma.session.findFirst({
      where: { token: tokenHash, expiresAt: { gt: new Date() } },
      include: { user: true }
    });

    if (!session) {
      res.status(401).json({ error: 'Сессия не найдена' });
      return;
    }

    res.status(200).json({
      id: session.user.id,
      phone: session.user.phone,
      email: session.user.email,
      fullName: session.user.fullName,
      role: session.user.role
    });
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера' });
  }
};