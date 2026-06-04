import { Router } from 'express';
import { register, login } from '../controllers/authController.js'; // Импортируем обе функции

const router = Router();

router.post('/register', register);
router.post('/login', login); // Добавь эту строку!

export default router;