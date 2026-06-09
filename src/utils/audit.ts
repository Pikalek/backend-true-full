import { Prisma } from '@prisma/client';
import prisma from '../db.js';

type AuditPayload = {
  actorId?: string | null;
  action: string;
  entityType: string;
  entityId?: string | null;
  meta?: Record<string, unknown>;
};

export const writeAuditLog = async (payload: AuditPayload) => {
  try {
    await prisma.auditLog.create({
      data: {
        actorId: payload.actorId ?? null,
        action: payload.action,
        entityType: payload.entityType,
        entityId: payload.entityId ?? null,
        meta: payload.meta ? (payload.meta as Prisma.InputJsonValue) : undefined,
      },
    });
  } catch (error) {
    console.error('Audit log write failed:', error);
  }
};
