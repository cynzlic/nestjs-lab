import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { Readable } from 'stream';
import {
  DeleteObjectCommand,
  GetObjectCommand,
  HeadBucketCommand,
} from '@aws-sdk/client-s3';
import { makeConfig } from '@auth/testing/auth-config.fixture';
import { FsPhotoStorage } from './fs-photo.storage';
import { createPhotoStorage } from './photo-storage.factory';
import { S3PhotoStorage } from './s3-photo.storage';

describe('FsPhotoStorage', () => {
  let parent: string;
  let root: string;
  let storage: FsPhotoStorage;

  beforeEach(() => {
    parent = mkdtempSync(join(tmpdir(), 'photos-'));
    root = join(parent, 'root');
    mkdirSync(join(root, 'photos'), { recursive: true });
    writeFileSync(join(root, 'photos', 'a.webp'), 'bytes');
    writeFileSync(join(parent, 'secret'), 'outside');
    storage = new FsPhotoStorage(root, 16);
  });

  afterEach(() => {
    rmSync(parent, { recursive: true, force: true });
  });

  it('reads objects under the root', async () => {
    const result = await storage.read('photos/a.webp');
    expect(result.status).toBe('found');
    expect(result).toEqual({ status: 'found', body: Buffer.from('bytes') });
  });

  it('reports missing objects as not_found', async () => {
    await expect(storage.read('photos/b.webp')).resolves.toEqual({
      status: 'not_found',
    });
  });

  it.each(['../secret', 'photos/../../secret', '/etc/passwd', '..'])(
    'refuses traversal key %s',
    async (key) => {
      await expect(storage.read(key)).resolves.toEqual({
        status: 'unavailable',
      });
      await expect(storage.delete(key)).resolves.toEqual({
        status: 'deleted',
      });
    },
  );

  it('refuses objects above the size cap', async () => {
    writeFileSync(join(root, 'photos', 'big.webp'), Buffer.alloc(17));
    await expect(storage.read('photos/big.webp')).resolves.toEqual({
      status: 'unavailable',
    });
  });

  it('reports read errors other than ENOENT as unavailable', async () => {
    await expect(storage.read('photos')).resolves.toEqual({
      status: 'unavailable',
    });
    await expect(storage.delete('photos')).resolves.toEqual({
      status: 'unavailable',
    });
  });

  it('deletes objects idempotently', async () => {
    await expect(storage.delete('photos/a.webp')).resolves.toEqual({
      status: 'deleted',
    });
    await expect(storage.delete('photos/a.webp')).resolves.toEqual({
      status: 'deleted',
    });
    await expect(storage.read('photos/a.webp')).resolves.toEqual({
      status: 'not_found',
    });
  });

  it('is healthy only when the root directory exists', async () => {
    await expect(storage.isHealthy()).resolves.toBe(true);
    await expect(
      new FsPhotoStorage(join(parent, 'missing'), 16).isHealthy(),
    ).resolves.toBe(false);
  });
});

describe('S3PhotoStorage', () => {
  const send = jest.fn<Promise<unknown>, [unknown]>();
  const storage = new S3PhotoStorage({ send } as never, 'bucket', 16);

  beforeEach(() => send.mockReset());

  it('returns a Readable body as-is', async () => {
    const body = Readable.from(['x']);
    send.mockResolvedValue({ Body: body });
    await expect(storage.read('photos/a.webp')).resolves.toEqual({
      status: 'found',
      body,
    });
    const command = send.mock.calls[0][0] as GetObjectCommand;
    expect(command).toBeInstanceOf(GetObjectCommand);
    expect(command.input).toEqual({ Bucket: 'bucket', Key: 'photos/a.webp' });
  });

  it('buffers byte-stream bodies', async () => {
    send.mockResolvedValue({
      Body: {
        transformToByteArray: () => Promise.resolve(new Uint8Array([1, 2])),
      },
    });
    const result = await storage.read('k');
    expect(result.status === 'found' && result.body).toEqual(
      Buffer.from([1, 2]),
    );
  });

  it('refuses objects whose ContentLength exceeds the cap', async () => {
    const body = Readable.from([Buffer.alloc(1)]);
    send.mockResolvedValue({ Body: body, ContentLength: 17 });
    await expect(storage.read('k')).resolves.toEqual({
      status: 'unavailable',
    });
    expect(body.destroyed).toBe(true);
    send.mockResolvedValue({
      Body: {
        transformToByteArray: () => Promise.resolve(new Uint8Array(17)),
      },
    });
    await expect(storage.read('k')).resolves.toEqual({
      status: 'unavailable',
    });
  });

  it('treats a missing body as unavailable', async () => {
    send.mockResolvedValue({});
    await expect(storage.read('k')).resolves.toEqual({
      status: 'unavailable',
    });
  });

  it('maps NoSuchKey to not_found and any other error to unavailable', async () => {
    send.mockRejectedValueOnce(
      Object.assign(new Error('x'), { name: 'NoSuchKey' }),
    );
    await expect(storage.read('k')).resolves.toEqual({ status: 'not_found' });
    send.mockRejectedValueOnce(
      Object.assign(new Error('x'), { name: 'AccessDenied' }),
    );
    await expect(storage.read('k')).resolves.toEqual({
      status: 'unavailable',
    });
    send.mockRejectedValueOnce('weird');
    await expect(storage.read('k')).resolves.toEqual({
      status: 'unavailable',
    });
  });

  it('never sends unsafe keys', async () => {
    await expect(storage.read('../x')).resolves.toEqual({
      status: 'unavailable',
    });
    await expect(storage.delete('../x')).resolves.toEqual({
      status: 'deleted',
    });
    expect(send).not.toHaveBeenCalled();
  });

  it('deletes objects and reports failures as unavailable', async () => {
    send.mockResolvedValueOnce({});
    await expect(storage.delete('k')).resolves.toEqual({ status: 'deleted' });
    expect(send.mock.calls[0][0]).toBeInstanceOf(DeleteObjectCommand);
    send.mockRejectedValueOnce(new Error('down'));
    await expect(storage.delete('k')).resolves.toEqual({
      status: 'unavailable',
    });
  });

  it('checks bucket reachability for health', async () => {
    send.mockResolvedValueOnce({});
    await expect(storage.isHealthy()).resolves.toBe(true);
    expect(send.mock.calls[0][0]).toBeInstanceOf(HeadBucketCommand);
    send.mockRejectedValueOnce(new Error('down'));
    await expect(storage.isHealthy()).resolves.toBe(false);
  });
});

describe('createPhotoStorage', () => {
  const s3 = {
    PHOTO_STORAGE_DRIVER: 's3',
    PHOTO_STORAGE_S3_REGION: 'eu-central-1',
    PHOTO_STORAGE_S3_BUCKET: 'bucket',
    PHOTO_STORAGE_S3_ACCESS_KEY_ID: 'id',
    PHOTO_STORAGE_S3_SECRET_ACCESS_KEY: 'secret',
    PHOTO_STORAGE_S3_CONNECT_TIMEOUT_MS: 2000,
    PHOTO_STORAGE_S3_REQUEST_TIMEOUT_MS: 5000,
    PHOTO_MAX_BYTES: 1024,
  };

  it('creates the local driver outside production', () => {
    expect(
      createPhotoStorage(
        makeConfig({
          PHOTO_STORAGE_DRIVER: 'fs',
          PHOTO_STORAGE_FS_ROOT: './var/photos',
          PHOTO_MAX_BYTES: 1024,
          NODE_ENV: 'development',
        }),
      ),
    ).toBeInstanceOf(FsPhotoStorage);
  });

  it('refuses the local driver in production', () => {
    expect(() =>
      createPhotoStorage(
        makeConfig({
          PHOTO_STORAGE_DRIVER: 'fs',
          PHOTO_STORAGE_FS_ROOT: './var/photos',
          NODE_ENV: 'production',
        }),
      ),
    ).toThrow(/not allowed in production/);
  });

  it('creates the S3 driver with or without a custom endpoint', () => {
    expect(createPhotoStorage(makeConfig(s3))).toBeInstanceOf(S3PhotoStorage);
    expect(
      createPhotoStorage(
        makeConfig({
          ...s3,
          PHOTO_STORAGE_S3_ENDPOINT: 'http://minio:9000',
          PHOTO_STORAGE_S3_FORCE_PATH_STYLE: true,
        }),
      ),
    ).toBeInstanceOf(S3PhotoStorage);
  });

  it('fails startup on incomplete or unknown configuration', () => {
    expect(() =>
      createPhotoStorage(makeConfig({ ...s3, PHOTO_STORAGE_S3_BUCKET: '' })),
    ).toThrow(/PHOTO_STORAGE_S3_BUCKET/);
    expect(() => createPhotoStorage(makeConfig({}))).toThrow(/not configured/);
    expect(() =>
      createPhotoStorage(
        makeConfig({ ...s3, PHOTO_STORAGE_S3_REQUEST_TIMEOUT_MS: -1 }),
      ),
    ).toThrow(/PHOTO_STORAGE_S3_REQUEST_TIMEOUT_MS/);
    expect(() =>
      createPhotoStorage(makeConfig({ ...s3, PHOTO_MAX_BYTES: 'lots' })),
    ).toThrow(/PHOTO_MAX_BYTES/);
  });
});
