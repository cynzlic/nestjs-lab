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

export function createPhotoStorage(config: ConfigService): PhotoStoragePort {
  const driver = config.get('PHOTO_STORAGE_DRIVER');
  if (driver === 'fs') {
    if (config.get('NODE_ENV') === 'production') {
      throw new Error('Local photo storage is not allowed in production');
    }
    return new FsPhotoStorage(required(config, 'PHOTO_STORAGE_FS_ROOT'));
  }
  if (driver !== 's3') {
    throw new Error('Photo storage driver is not configured');
  }
  const endpoint = config.get('PHOTO_STORAGE_S3_ENDPOINT');
  const client = new S3Client({
    region: required(config, 'PHOTO_STORAGE_S3_REGION'),
    ...(typeof endpoint === 'string' && endpoint.length > 0
      ? { endpoint }
      : {}),
    forcePathStyle:
      String(config.get('PHOTO_STORAGE_S3_FORCE_PATH_STYLE')) === 'true',
    credentials: {
      accessKeyId: required(config, 'PHOTO_STORAGE_S3_ACCESS_KEY_ID'),
      secretAccessKey: required(config, 'PHOTO_STORAGE_S3_SECRET_ACCESS_KEY'),
    },
  });
  return new S3PhotoStorage(
    client,
    required(config, 'PHOTO_STORAGE_S3_BUCKET'),
  );
}
