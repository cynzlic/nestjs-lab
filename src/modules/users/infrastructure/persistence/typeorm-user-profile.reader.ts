import { Injectable } from '@nestjs/common';
import { DataSource } from 'typeorm';
import { UserEntity } from '@auth/domain/entities/user.entity';
import type { UserProfileReaderPort } from '@/modules/users/application/ports/user-profile-reader.port';
import type {
  UserPhotoRecord,
  UserProfileRecord,
} from '@/modules/users/domain/policies/user-profile.policy';

const CANONICAL_UUID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

@Injectable()
export class TypeormUserProfileReader implements UserProfileReaderPort {
  constructor(private readonly dataSource: DataSource) {}

  async findProfile(userId: string): Promise<UserProfileRecord | null> {
    if (!CANONICAL_UUID.test(userId)) {
      return null;
    }
    const row = await this.dataSource.getRepository(UserEntity).findOne({
      where: { id: userId },
      select: {
        id: true,
        email: true,
        displayName: true,
        photoKey: true,
        status: true,
        createdAt: true,
        updatedAt: true,
      },
    });
    if (row === null || row.id !== userId) {
      return null;
    }
    return {
      id: row.id,
      email: row.email,
      displayName: row.displayName ?? null,
      photoKey: row.photoKey ?? null,
      status: row.status,
      createdAt: row.createdAt,
      updatedAt: row.updatedAt ?? row.createdAt,
    };
  }

  async findPhotoRef(userId: string): Promise<UserPhotoRecord | null> {
    if (!CANONICAL_UUID.test(userId)) {
      return null;
    }
    const row = await this.dataSource.getRepository(UserEntity).findOne({
      where: { id: userId },
      select: { id: true, status: true, photoKey: true },
    });
    if (row === null || row.id !== userId) {
      return null;
    }
    return { id: row.id, status: row.status, photoKey: row.photoKey ?? null };
  }
}
