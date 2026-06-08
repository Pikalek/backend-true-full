import nodeCrypto from 'crypto';

const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH_BYTES = 12;
const AUTH_TAG_LENGTH_BYTES = 16;
const ENCRYPTION_KEY_ENV = 'DATA_ENCRYPTION_KEY';

const getEncryptionKey = (): Buffer => {
  const rawKey = process.env[ENCRYPTION_KEY_ENV];

  if (!rawKey) {
    throw new Error(`${ENCRYPTION_KEY_ENV} is required`);
  }

  const candidates = [
    Buffer.from(rawKey, 'base64'),
    Buffer.from(rawKey, 'hex'),
    Buffer.from(rawKey, 'utf8'),
  ];

  const key = candidates.find((candidate) => candidate.length === 32);

  if (!key) {
    throw new Error(`${ENCRYPTION_KEY_ENV} must be exactly 32 bytes`);
  }

  return key;
};

export const encrypt = (value: string | null | undefined): string | null => {
  if (value === null || value === undefined || value === '') {
    return null;
  }

  const iv = nodeCrypto.randomBytes(IV_LENGTH_BYTES);
  const cipher = nodeCrypto.createCipheriv(ALGORITHM, getEncryptionKey(), iv, {
    authTagLength: AUTH_TAG_LENGTH_BYTES,
  });

  const encrypted = Buffer.concat([
    cipher.update(value, 'utf8'),
    cipher.final(),
  ]);
  const authTag = cipher.getAuthTag();

  return [
    'v1',
    iv.toString('base64'),
    authTag.toString('base64'),
    encrypted.toString('base64'),
  ].join(':');
};

export const decrypt = (value: string | null | undefined): string | null => {
  if (!value) {
    return null;
  }

  const [version, ivBase64, authTagBase64, encryptedBase64] = value.split(':');
  if (
    version !== 'v1' ||
    !ivBase64 ||
    !authTagBase64 ||
    !encryptedBase64
  ) {
    throw new Error('Invalid encrypted value format');
  }

  const iv = Buffer.from(ivBase64, 'base64');
  const authTag = Buffer.from(authTagBase64, 'base64');
  const encrypted = Buffer.from(encryptedBase64, 'base64');

  const decipher = nodeCrypto.createDecipheriv(
    ALGORITHM,
    getEncryptionKey(),
    iv,
    { authTagLength: AUTH_TAG_LENGTH_BYTES },
  );
  decipher.setAuthTag(authTag);

  return Buffer.concat([
    decipher.update(encrypted),
    decipher.final(),
  ]).toString('utf8');
};
