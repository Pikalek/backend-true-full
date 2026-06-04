import { Router } from 'express';
import { createOrder } from '../controllers/orderController.js'; // Убедись, что экспорт функции правильный
import { authenticateToken } from '../middleware/authMiddleware.js'; // Твой middleware

const router = Router();

router.post('/', authenticateToken, createOrder);

export default router;