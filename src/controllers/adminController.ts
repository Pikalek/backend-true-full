import { Response } from 'express';
import prisma from '../db.js';
import { AuthenticatedRequest } from '../middleware/authMiddleware.js';

const requireAdmin = (req: AuthenticatedRequest, res: Response): boolean => {
  if (String(req.user?.role) !== 'admin') {
    res.status(403).json({ error: 'Доступ запрещён' });
    return false;
  }
  return true;
};

export const getAdminDashboard = async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  try {
    if (!requireAdmin(req, res)) return;

    const [usersCount, ordersCount, pendingOrders, disputedOrders] = await Promise.all([
      prisma.user.count(),
      prisma.order.count(),
      prisma.order.count({ where: { status: 'pending' } }),
      prisma.order.count({ where: { status: 'disputed' as any } }),
    ]);

    res.json({ usersCount, ordersCount, pendingOrders, disputedOrders });
  } catch (error) {
    res.status(500).json({ error: 'Ошибка получения статистики' });
  }
};

export const getAdminUsers = async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  try {
    if (!requireAdmin(req, res)) return;

    const users = await prisma.user.findMany({
      orderBy: { createdAt: 'desc' },
      select: {
        id: true,
        phone: true,
        email: true,
        fullName: true,
        role: true,
        createdAt: true,
        isDocumentsVerified: true,
        isSmsEnabled: true,
        isOtpEnabled: true,
        twoFactorEnabled: true,
      },
      take: 200,
    });

    res.json({ users });
  } catch (error) {
    res.status(500).json({ error: 'Ошибка получения пользователей' });
  }
};

export const getAdminOrders = async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  try {
    if (!requireAdmin(req, res)) return;

    const orders = await prisma.order.findMany({
      orderBy: { createdAt: 'desc' },
      take: 200,
      include: {
        client: { select: { id: true, fullName: true, phone: true } },
        provider: { select: { id: true, fullName: true, phone: true } },
      },
    });

    res.json({ orders });
  } catch (error) {
    res.status(500).json({ error: 'Ошибка получения заказов' });
  }
};

export const getAdminAuditLogs = async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  try {
    if (!requireAdmin(req, res)) return;

    const logs = await prisma.auditLog.findMany({
      orderBy: { createdAt: 'desc' },
      take: 200,
      include: {
        actor: { select: { id: true, fullName: true, phone: true, role: true } },
      },
    });

    res.json({ logs });
  } catch (error) {
    res.status(500).json({ error: 'Ошибка получения журнала аудита' });
  }
};
