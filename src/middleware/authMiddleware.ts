import { Request, Response, NextFunction } from 'express';
import crypto from 'crypto';
import prisma from '../db.js';
import { UserRole } from '@prisma/client';

export interface AuthenticatedRequest extends Request {
  user?: { id: string; phone: string; role: UserRole };
}

export const authenticateToken = async (req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> => {
  try {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
      res.status(401).json({ error: 'Токен отсутствует' });
      return;
    }

    // Хэшируем токен для безопасного поиска
    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');

    const session = await prisma.session.findFirst({
      where: { 
        token: tokenHash, 
        expiresAt: { gt: new Date() } 
      },
      include: { user: true },
    });

    // Проверяем наличие сессии и связанного с ней пользователя
    if (!session || !session.user) {
      res.status(401).json({ error: 'Неверный или просроченный токен' });
      return;
    }

    // Присваиваем данные пользователя в request
    req.user = { 
      id: session.user.id, 
      phone: session.user.phone, 
      role: session.user.role 
    };
    
    next();
  } catch (error) {
    console.error('Auth Middleware Error:', error);
    res.status(500).json({ error: 'Ошибка сервера при проверке авторизации' });
  }
};