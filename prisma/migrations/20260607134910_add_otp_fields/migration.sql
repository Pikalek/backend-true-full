-- AlterTable
ALTER TABLE "User" ADD COLUMN     "isOtpEnabled" BOOLEAN NOT NULL DEFAULT false,
ADD COLUMN     "otpSecret" TEXT;
