import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import prisma from './db.js';
import authRoutes from './routes/authRoutes.js';
import orderRoutes from './routes/orderRoutes.js';
import adminRoutes from './routes/adminRoutes.js';

const app = express();
const PORT = process.env.PORT || 5000;

app.set('trust proxy', 1);
app.use(cors());
app.use(express.json({ limit: '10mb' }));

app.use('/api/orders', orderRoutes);
app.use('/api/auth', authRoutes);
app.use('/api/admin', adminRoutes);

void prisma.$executeRawUnsafe(`
  CREATE TABLE IF NOT EXISTS "AuditLog" (
    "id" TEXT PRIMARY KEY,
    "actorId" TEXT NULL,
    "action" TEXT NOT NULL,
    "entityType" TEXT NOT NULL,
    "entityId" TEXT NULL,
    "meta" JSONB NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT NOW()
  )
`);

app.get('/api/health', (req, res) => {
  res.json({
    status: 'OK',
    message: 'SafeService Backend работает в штатном режиме',
    timestamp: new Date(),
  });
});

app.listen(PORT, () => {
  console.log('===========================================');
  console.log('   SAFE-SERVICE SECURITY SERVER   ');
  console.log('===========================================');
  console.log(`[SUCCESS] Сервер успешно запущен на порту: ${PORT}`);
});
