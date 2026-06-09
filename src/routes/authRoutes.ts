import { Router } from 'express';
import {
  register,
  login,
  getMe,
  toggle2FA,
  get2FAStatus,
  requestTwoFactor,
  verifyTwoFactorCode,
  verifyTotpCode,
  verifySmsCode,
  generateOtpSetup,
  verifyOtpToken,
  generateBackupCodesRoute,
  backupCodesStatus,
  resetBackupCodes,
  verifyBackupCode,
  getAvailableMfaMethods,
  updateProfile,
  changePassword,
  getSessions,
  deleteSession,
  deleteOtherSessions,
} from '../controllers/authController.js';
import { authenticateToken } from '../middleware/authMiddleware.js';

const router = Router();

// Базовая аутентификация
router.post('/register', register);
router.post('/login', login);
router.get('/me', getMe);
router.post('/update-identity', authenticateToken, updateProfile);
router.post('/change-password', authenticateToken, changePassword);

// Группа 2FA (единый стандарт)
router.post('/2fa/toggle', authenticateToken, toggle2FA);
router.get('/2fa/status', authenticateToken, get2FAStatus);
router.post('/2fa/request', authenticateToken, requestTwoFactor);
router.post('/2fa/verify', authenticateToken, verifyTwoFactorCode);
router.post('/2fa/verify-totp', authenticateToken, verifyTotpCode);
router.post('/2fa/verify-sms', authenticateToken, verifySmsCode);
router.post('/2fa/otp/setup', authenticateToken, generateOtpSetup);
router.post('/2fa/otp/verify', authenticateToken, verifyOtpToken);
router.post(
  '/2fa/backup-codes/generate',
  authenticateToken,
  generateBackupCodesRoute,
);
router.get('/2fa/backup-codes/status', authenticateToken, backupCodesStatus);
router.post('/2fa/backup-codes/reset', authenticateToken, resetBackupCodes);
router.post('/2fa/backup-code/verify', authenticateToken, verifyBackupCode);
router.get('/2fa/available-methods', authenticateToken, getAvailableMfaMethods);

// Сессии
router.get('/sessions', authenticateToken, getSessions);
router.delete('/sessions/others', authenticateToken, deleteOtherSessions);
router.delete('/sessions/:sessionId', authenticateToken, deleteSession);

export default router;
