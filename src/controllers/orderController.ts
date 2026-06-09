import { Response } from 'express';
import prisma from '../db.js';
import { AuthenticatedRequest } from '../middleware/authMiddleware.js';
import { OrderStatus, UserRole } from '@prisma/client';
import { writeAuditLog } from '../utils/audit.js';

export const createOrder = async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  try {
    const { amount } = req.body;
    const clientId = req.user!.id;

    if (!amount || isNaN(parseFloat(amount)) || parseFloat(amount) <= 0) {
      res.status(400).json({ error: 'Укажите корректную сумму' });
      return;
    }

    const order = await prisma.order.create({
      data: {
        clientId,
        amount: parseFloat(amount),
        status: OrderStatus.pending,
      },
    });

    void writeAuditLog({
      actorId: clientId,
      action: 'order.create',
      entityType: 'order',
      entityId: order.id,
      meta: { amount: order.amount },
    });

    res.status(201).json({ message: 'Заказ создан', order });
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера при создании заказа' });
  }
};

export const getOrders = async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  try {
    const { id, role } = req.user!;

    const where =
      role === UserRole.client ? { clientId: id } : { OR: [{ providerId: id }, { status: OrderStatus.pending }] };

    const orders = await prisma.order.findMany({ where, orderBy: { createdAt: 'desc' } });
    res.status(200).json(orders);
  } catch (error) {
    res.status(500).json({ error: 'Ошибка при получении списка заказов' });
  }
};

export const updateOrderStatus = async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  try {
    const id = req.params.id as string;
    const { status } = req.body;
    const { id: userId, role } = req.user!;

    if (!Object.values(OrderStatus).includes(status)) {
      res.status(400).json({ error: 'Неверный статус' });
      return;
    }

    const order = await prisma.order.findUnique({ where: { id } });
    if (!order) {
      res.status(404).json({ error: 'Заказ не найден' });
      return;
    }

    if (role === UserRole.provider && status === OrderStatus.active && order.status === OrderStatus.pending) {
      await prisma.order.update({ where: { id }, data: { status, providerId: userId } });
      void writeAuditLog({
        actorId: userId,
        action: 'order.accept',
        entityType: 'order',
        entityId: id,
        meta: { from: order.status, to: status },
      });
    } else if (role === UserRole.client && order.clientId === userId) {
      await prisma.order.update({ where: { id }, data: { status } });
      void writeAuditLog({
        actorId: userId,
        action: 'order.status.update',
        entityType: 'order',
        entityId: id,
        meta: { from: order.status, to: status },
      });
    } else {
      res.status(403).json({ error: 'Нет доступа к изменению заказа' });
      return;
    }

    res.status(200).json({ message: 'Статус обновлен' });
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера' });
  }
};
