import type { ValueOf } from '@/common/types';
import {
  Check,
  Entity,
  PrimaryGeneratedColumn,
  Column,
  CreateDateColumn,
  Index,
} from 'typeorm';

export const USER_STATUSES = {
  ACTIVE: 'active',
  PENDING: 'pending',
  BLOCKED: 'blocked',
  DELETING: 'deleting',
  DELETED: 'deleted',
} as const;

export type UserStatus = ValueOf<typeof USER_STATUSES>;

export function isUserActive<T extends Pick<UserEntity, 'status'>>(
  user: T | null,
): user is T {
  return user !== null && user.status === USER_STATUSES.ACTIVE;
}

@Entity('users')
@Check('chk_users_email_normalized', `"email" = lower(btrim("email"))`)
export class UserEntity {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @Index('idx_users_email_unique', { unique: true })
  @Column({ type: 'varchar', length: 320 })
  email!: string;

  @Column({ name: 'password_hash', type: 'text' })
  passwordHash!: string;

  @Column({ type: 'enum', enum: USER_STATUSES })
  status!: UserStatus;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt!: Date;
}
