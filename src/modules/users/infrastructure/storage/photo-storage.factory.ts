import { S3Client } from '@aws-sdk/client-s3';
import type { ConfigService } from '@/core/config/config.service';
import type { PhotoStoragePort } from '@/modules/users/application/ports/photo-storage.port';
import { FsPhotoStorage } from './fs-photo.storage';
import { S3PhotoStorage } from './s3-photo.storage';

function required(
  config: ConfigService,
  key: Parameters<ConfigService['get']>[0],
) {
  const value = config.get(key);
  if (typeof value !== 'string' || value.length === 0) {
    throw new Error(`Photo storage configuration is incomplete: ${key}`);
  }
  return value;
}

function positiveInteger(
  config: ConfigService,
  key: Parameters<ConfigService['get']>[0],
): number {
  const value = Number(config.get(key));
  if (!Number.isInteger(value) || value <= 0) {
    throw new Error(`Photo storage configuration is invalid: ${key}`);
  }
  return value;
}

export function createPhotoStorage(config: ConfigService): PhotoStoragePort {
  const driver = config.get('PHOTO_STORAGE_DRIVER');
  if (driver !== 'fs' && driver !== 's3') {
    throw new Error('Photo storage driver is not configured');
  }
  if (driver === 'fs' && config.get('NODE_ENV') === 'production') {
    throw new Error('Local photo storage is not allowed in production');
  }
  const maxBytes = positiveInteger(config, 'PHOTO_MAX_BYTES');
  if (driver === 'fs') {
    return new FsPhotoStorage(
      required(config, 'PHOTO_STORAGE_FS_ROOT'),
      maxBytes,
    );
  }
  const endpoint = config.get('PHOTO_STORAGE_S3_ENDPOINT');
  const client = new S3Client({
    region: required(config, 'PHOTO_STORAGE_S3_REGION'),
    ...(typeof endpoint === 'string' && endpoint.length > 0
      ? { endpoint }
      : {}),
    forcePathStyle:
      String(config.get('PHOTO_STORAGE_S3_FORCE_PATH_STYLE')) === 'true',
    requestHandler: {
      connectionTimeout: positiveInteger(
        config,
        'PHOTO_STORAGE_S3_CONNECT_TIMEOUT_MS',
      ),
      requestTimeout: positiveInteger(
        config,
        'PHOTO_STORAGE_S3_REQUEST_TIMEOUT_MS',
      ),
    },
    credentials: {
      accessKeyId: required(config, 'PHOTO_STORAGE_S3_ACCESS_KEY_ID'),
      secretAccessKey: required(config, 'PHOTO_STORAGE_S3_SECRET_ACCESS_KEY'),
    },
  });
  return new S3PhotoStorage(
    client,
    required(config, 'PHOTO_STORAGE_S3_BUCKET'),
    maxBytes,
  );
}
