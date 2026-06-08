import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import authRoutes from './routes/authRoutes.js';
import orderRoutes from './routes/orderRoutes.js'; // Добавь эту строку

const app = express();
const PORT = process.env.PORT || 5000;

// Middleware для обработки JSON и CORS
app.use(cors());
app.use(express.json({ limit: '10mb' }));

// Подключаем маршруты авторизации
app.use('/api/orders', orderRoutes);
app.use('/api/auth', authRoutes);

// Проверочный эндпоинт (Health Check)
app.get('/api/health', (req, res) => {
  res.json({
    status: 'OK',
    message: 'SafeService Backend работает в штатном режиме',
    timestamp: new Date(),
  });
});

app.listen(PORT, () => {
  console.log(`===========================================`);
  console.log(`   🛡️  SAFE-SERVICE SECURITY SERVER  🛡️   `);
  console.log(`===========================================`);
  console.log(`[SUCCESS] Сервер успешно запущен на порту: ${PORT}`);
});
