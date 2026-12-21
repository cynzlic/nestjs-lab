import { USER_STATUSES } from '@auth/domain/entities/user.entity';
import { makeConfig } from '@auth/testing/auth-config.fixture';
import type { PhotoStoragePort } from '@/modules/users/application/ports/photo-storage.port';
import type { UserProfileReaderPort } from '@/modules/users/application/ports/user-profile-reader.port';
import type { UsersAuditPort } from '@/modules/users/application/ports/users-audit.port';
import {
  UserNotFoundError,
  UsersUnavailableError,
} from '@/modules/users/domain/errors/users.errors';
import { Readable } from 'stream';
import { PhotoStreamService } from './photo-stream.service';
import { UserProfileService } from './user-profile.service';
import type {
  UserReadAccessService,
  UserReadContext,
} from './user-read-access.service';

const context: UserReadContext = {
  requestId: 'req-1',
  actorUserId: 'actor',
  operation: 'users.photo.read',
  route: 'GET /users/:userId/photo',
  startedAt: Date.now(),
};

describe('UserProfileService', () => {
  const authorize = jest.fn();
  const findProfile = jest.fn();
  const findPhotoRef = jest.fn();
  const read = jest.fn();
  const record = jest.fn();
  let service: UserProfileService;

  const authorizeAs = (scope: 'self' | 'foreign', targetUserId: string) =>
    authorize.mockResolvedValue({
      scope,
      targetUserId,
      audit: { actorUserId: 'actor', scope, targetUserId },
    });

  beforeEach(() => {
    for (const mock of [authorize, findProfile, findPhotoRef, read, record]) {
      mock.mockReset();
    }
    service = new UserProfileService(
      { authorize } as unknown as UserReadAccessService,
      { findProfile, findPhotoRef } as UserProfileReaderPort,
      { read } as unknown as PhotoStoragePort,
      { record } as UsersAuditPort,
      makeConfig({
        PUBLIC_API_BASE_URL: 'https://api.test',
        PHOTO_MAX_BYTES: 8,
      }),
      new PhotoStreamService(),
    );
  });

  it('authorizes before querying the profile', async () => {
    authorize.mockRejectedValue(new Error('denied'));
    await expect(service.getProfile(context, 'x')).rejects.toThrow('denied');
    expect(findProfile).not.toHaveBeenCalled();
  });

  it('returns the public profile and audits foreign reads', async () => {
    authorizeAs('foreign', 'u1');
    findProfile.mockResolvedValue({
      id: 'u1',
      email: 'u1@example.com',
      displayName: null,
      photoKey: 'k',
      status: USER_STATUSES.BLOCKED,
      createdAt: new Date(0),
      updatedAt: new Date(0),
    });
    await expect(service.getProfile(context, 'u1')).resolves.toMatchObject({
      photoUrl: 'https://api.test/users/u1/photo',
      status: 'blocked',
    });
    expect(record).toHaveBeenCalledWith(
      'users.read.allowed',
      expect.objectContaining({ outcome: 'allowed', targetUserId: 'u1' }),
    );
  });

  it('maps a missing profile to 404', async () => {
    authorizeAs('self', 'actor');
    findProfile.mockResolvedValue(null);
    await expect(service.getProfile(context, 'actor')).rejects.toBeInstanceOf(
      UserNotFoundError,
    );
  });

  it('maps database failures to 503', async () => {
    authorizeAs('self', 'actor');
    findPhotoRef.mockRejectedValue(new Error('db down'));
    await expect(service.getPhoto(context, 'actor')).rejects.toMatchObject({
      dependency: 'users_db',
    });
  });

  it('returns 404 without storage access for hidden photos', async () => {
    authorizeAs('self', 'actor');
    findPhotoRef.mockResolvedValue({
      id: 'actor',
      status: USER_STATUSES.DELETING,
      photoKey: 'k',
    });
    await expect(service.getPhoto(context, 'actor')).rejects.toBeInstanceOf(
      UserNotFoundError,
    );
    expect(read).not.toHaveBeenCalled();
  });

  it.each([
    [{ status: 'not_found' }, 'photo_mismatch', 'users.photo.mismatch'],
    [
      { status: 'unavailable' },
      'photo_storage',
      'users.dependency.unavailable',
    ],
  ])('maps storage %p to 503 %s', async (result, dependency, event) => {
    authorizeAs('self', 'actor');
    findPhotoRef.mockResolvedValue({
      id: 'actor',
      status: USER_STATUSES.ACTIVE,
      photoKey: 'k',
    });
    read.mockResolvedValue(result);
    const error = await service
      .getPhoto(context, 'actor')
      .catch((e: unknown) => e);
    expect(error).toBeInstanceOf(UsersUnavailableError);
    expect((error as UsersUnavailableError).dependency).toBe(dependency);
    expect(record).toHaveBeenCalledWith(event, expect.anything());
  });

  it('treats storage exceptions as unavailable', async () => {
    authorizeAs('self', 'actor');
    findPhotoRef.mockResolvedValue({
      id: 'actor',
      status: USER_STATUSES.ACTIVE,
      photoKey: 'k',
    });
    read.mockRejectedValue(new Error('boom'));
    await expect(service.getPhoto(context, 'actor')).rejects.toMatchObject({
      dependency: 'photo_storage',
    });
  });

  it('returns the photo body for self without auditing success', async () => {
    authorizeAs('self', 'actor');
    findPhotoRef.mockResolvedValue({
      id: 'actor',
      status: USER_STATUSES.ACTIVE,
      photoKey: 'k',
    });
    const body = Buffer.from('webp');
    read.mockResolvedValue({ status: 'found', body });
    await expect(service.getPhoto(context, 'actor')).resolves.toEqual({
      body,
    });
    expect(record).not.toHaveBeenCalled();
  });

  const storedPhoto = (photoKey: string) => {
    authorizeAs('self', 'actor');
    findPhotoRef.mockResolvedValue({
      id: 'actor',
      status: USER_STATUSES.ACTIVE,
      photoKey,
    });
  };

  it('fails closed on an unsafe stored photo key without calling storage', async () => {
    storedPhoto('../../etc/passwd');
    await expect(service.getPhoto(context, 'actor')).rejects.toMatchObject({
      status: 503,
      dependency: 'photo_key_invalid',
    });
    expect(read).not.toHaveBeenCalled();
    expect(record).toHaveBeenCalledWith(
      'users.dependency.unavailable',
      expect.objectContaining({ dependency: 'photo_key_invalid' }),
    );
    expect(record).not.toHaveBeenCalledWith(
      'users.photo.mismatch',
      expect.anything(),
    );
  });

  it('maps an oversized buffered photo to 503', async () => {
    storedPhoto('k');
    read.mockResolvedValue({ status: 'found', body: Buffer.alloc(9) });
    await expect(service.getPhoto(context, 'actor')).rejects.toMatchObject({
      dependency: 'photo_storage',
    });
  });

  it('maps a stream failing before the first byte to 503', async () => {
    storedPhoto('k');
    const body = new Readable({
      read() {
        this.destroy(new Error('ECONNRESET at s3.internal'));
      },
    });
    read.mockResolvedValue({ status: 'found', body });
    await expect(service.getPhoto(context, 'actor')).rejects.toMatchObject({
      dependency: 'photo_storage',
    });
  });

  it('audits a stream failing after the first byte', async () => {
    storedPhoto('k');
    let sent = false;
    const body = new Readable({
      read() {
        if (sent) {
          this.destroy(new Error('ECONNRESET at s3.internal'));
          return;
        }
        sent = true;
        this.push(Buffer.from('RIFF'));
      },
    });
    read.mockResolvedValue({ status: 'found', body });
    const photo = await service.getPhoto(context, 'actor');
    const stream = photo.body as Readable;
    const failure = await new Promise<Error>((resolve) => {
      stream.on('error', resolve);
      stream.resume();
    });
    expect(failure.message).toBe('photo stream failed');
    expect(record).toHaveBeenCalledWith(
      'users.dependency.unavailable',
      expect.objectContaining({ dependency: 'photo_stream' }),
    );
  });

  it('refuses to start with an invalid photo size cap', () => {
    expect(
      () =>
        new UserProfileService(
          { authorize } as unknown as UserReadAccessService,
          { findProfile, findPhotoRef } as UserProfileReaderPort,
          { read } as unknown as PhotoStoragePort,
          { record } as UsersAuditPort,
          makeConfig({ PHOTO_MAX_BYTES: 0 }),
          new PhotoStreamService(),
        ),
    ).toThrow(/PHOTO_MAX_BYTES/);
  });
});
