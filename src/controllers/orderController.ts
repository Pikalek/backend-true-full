import { Response } from 'express';
import prisma from '../db.js';
import { AuthenticatedRequest } from '../middleware/authMiddleware.js';
import { OrderStatus, UserRole } from '@prisma/client';

// 1. Создание заказа (только для Client)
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
        status: OrderStatus.pending
      }
    });

    res.status(201).json({ message: 'Заказ создан', order });
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера при создании заказа' });
  }
};

// 2. Получение списка заказов (фильтрация по роли)
export const getOrders = async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  try {
    const { id, role } = req.user!;
    
    // Клиент видит только свои, провайдер видит все доступные (pending) или свои
    const where = role === UserRole.client 
      ? { clientId: id } 
      : { OR: [{ providerId: id }, { status: OrderStatus.pending }] };

    const orders = await prisma.order.findMany({ where, orderBy: { createdAt: 'desc' } });
    res.status(200).json(orders);
  } catch (error) {
    res.status(500).json({ error: 'Ошибка при получении списка заказов' });
  }
};

// 3. Смена статуса заказа (универсальный метод)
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
    if (!order) { res.status(404).json({ error: 'Заказ не найден' }); return; }

    // Логика прав доступа
    if (role === UserRole.provider && status === OrderStatus.active && order.status === OrderStatus.pending) {
      // Провайдер принимает заказ
      await prisma.order.update({ where: { id }, data: { status, providerId: userId } });
    } else if (role === UserRole.client && order.clientId === userId) {
      // Клиент меняет статус (например, completed или cancelled)
      await prisma.order.update({ where: { id }, data: { status } });
    } else {
      res.status(403).json({ error: 'Нет доступа к изменению заказа' });
      return;
    }

    res.status(200).json({ message: 'Статус обновлен' });
  } catch (error) {
    res.status(500).json({ error: 'Ошибка сервера' });
  }
};