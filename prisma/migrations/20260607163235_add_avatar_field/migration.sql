-- AlterTable
ALTER TABLE "User" ADD COLUMN     "avatarUrl" TEXT,
ADD COLUMN     "enabledMfaMethods" TEXT[] DEFAULT ARRAY[]::TEXT[];
