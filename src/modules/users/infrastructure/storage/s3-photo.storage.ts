import {
  DeleteObjectCommand,
  GetObjectCommand,
  HeadBucketCommand,
  type S3Client,
} from '@aws-sdk/client-s3';
import { Readable } from 'stream';
import type {
  PhotoDeleteResult,
  PhotoReadResult,
  PhotoStoragePort,
} from '@/modules/users/application/ports/photo-storage.port';
import { isSafePhotoKey } from '@/modules/users/domain/policies/photo-key.policy';

const NOT_FOUND_ERRORS: ReadonlySet<string> = new Set(['NoSuchKey']);

interface ByteStream {
  transformToByteArray(): Promise<Uint8Array>;
}

function errorName(error: unknown): string {
  return typeof error === 'object' && error !== null
    ? String((error as { name?: unknown }).name)
    : '';
}

function isByteStream(body: unknown): body is ByteStream {
  return (
    typeof body === 'object' &&
    body !== null &&
    typeof (body as Partial<ByteStream>).transformToByteArray === 'function'
  );
}

export class S3PhotoStorage implements PhotoStoragePort {
  constructor(
    private readonly client: Pick<S3Client, 'send'>,
    private readonly bucket: string,
  ) {}

  async read(key: string): Promise<PhotoReadResult> {
    if (!isSafePhotoKey(key)) {
      return { status: 'not_found' };
    }
    try {
      const response = await this.client.send(
        new GetObjectCommand({ Bucket: this.bucket, Key: key }),
      );
      const body: unknown = response.Body;
      if (body instanceof Readable) {
        return { status: 'found', body };
      }
      if (isByteStream(body)) {
        return {
          status: 'found',
          body: Buffer.from(await body.transformToByteArray()),
        };
      }
      return { status: 'unavailable' };
    } catch (error) {
      return NOT_FOUND_ERRORS.has(errorName(error))
        ? { status: 'not_found' }
        : { status: 'unavailable' };
    }
  }

  async delete(key: string): Promise<PhotoDeleteResult> {
    if (!isSafePhotoKey(key)) {
      return { status: 'deleted' };
    }
    try {
      await this.client.send(
        new DeleteObjectCommand({ Bucket: this.bucket, Key: key }),
      );
      return { status: 'deleted' };
    } catch {
      return { status: 'unavailable' };
    }
  }

  async isHealthy(): Promise<boolean> {
    try {
      await this.client.send(new HeadBucketCommand({ Bucket: this.bucket }));
      return true;
    } catch {
      return false;
    }
  }
}
