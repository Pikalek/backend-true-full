import { Router } from 'express';
import {
  register, login, getMe, toggle2FA, get2FAStatus,
  requestTwoFactor, verifyTwoFactorCode,
  getSessions, deleteSession, deleteOtherSessions,
} from '../controllers/authController.js';
import { authenticateToken } from '../middleware/authMiddleware.js';

const router = Router();

// Базовая аутентификация
router.post('/register', register);
router.post('/login', login);
router.get('/me', getMe);

// Группа 2FA (единый стандарт)
router.post('/2fa/toggle', authenticateToken, toggle2FA);
router.get('/2fa/status', authenticateToken, get2FAStatus);
router.post('/2fa/request', authenticateToken, requestTwoFactor);
router.post('/2fa/verify', authenticateToken, verifyTwoFactorCode);

// Сессии
router.get('/sessions', authenticateToken, getSessions);
router.delete('/sessions/others', authenticateToken, deleteOtherSessions);
router.delete('/sessions/:sessionId', authenticateToken, deleteSession);

export default router;