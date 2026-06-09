import { Router } from 'express';
import { authenticateToken } from '../middleware/authMiddleware.js';
import { getAdminAuditLogs, getAdminDashboard, getAdminOrders, getAdminUsers } from '../controllers/adminController.js';

const router = Router();

router.get('/dashboard', authenticateToken, getAdminDashboard);
router.get('/users', authenticateToken, getAdminUsers);
router.get('/orders', authenticateToken, getAdminOrders);
router.get('/audit-logs', authenticateToken, getAdminAuditLogs);

export default router;
