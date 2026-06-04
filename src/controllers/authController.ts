import { Request, Response } from 'express';
import bcrypt from 'bcrypt';
import crypto from 'crypto';
import prisma from '../db.js';
import { UserRole } from '@prisma/client';

const normalizePhone = (p: string): string | null => {
  if (!p) return null;
  const cleaned = p.replace(/\D/g, '');
  const normalized = cleaned.startsWith('8') && cleaned.length === 11 ? '7' + cleaned.substring(1) : cleaned;
  return (normalized.length >= 10 && normalized.length <= 15) ? normalized : null;
};

export const register = async (req: Request, res: Response): Promise<void> => {
  try {
    const { phone, password, fullName, role } = req.body;
    const cleanPhone = normalizePhone(phone);
    
    // Явная проверка роли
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

    const passwordHash = await bcrypt.hash(password, 10);
    const user = await prisma.user.create({ 
      data: { phone: cleanPhone, passwordHash, fullName, role } 
    });
    
    res.status(201).json({ 
      message: 'Пользователь зарегистрирован',
      user: { id: user.id, phone: user.phone, fullName: user.fullName, role: user.role } 
    });
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера при регистрации' });
  }
};

export const login = async (req: Request, res: Response): Promise<void> => {
  try {
    const { phone, password } = req.body;
    const normalized = normalizePhone(phone);
    
    if (!normalized) {
      res.status(400).json({ error: 'Неверный формат телефона' });
      return;
    }

    const user = await prisma.user.findUnique({ where: { phone: normalized } });
    
    if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
      res.status(401).json({ error: 'Неверные данные' });
      return;
    }

    const rawToken = crypto.randomBytes(32).toString('hex');
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    
    await prisma.session.create({ 
      data: { 
        userId: user.id, 
        token: tokenHash, 
        deviceName: req.headers['user-agent'] || 'unknown', 
        expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000) 
      } 
    });
    
    res.status(200).json({ 
      token: rawToken, 
      user: { id: user.id, phone: user.phone, fullName: user.fullName, role: user.role } 
    });
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера при входе' });
  }
};