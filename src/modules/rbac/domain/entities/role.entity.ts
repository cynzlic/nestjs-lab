import type { ValueOf } from '@/common/types';
import {
  Entity,
  PrimaryGeneratedColumn,
  Column,
  CreateDateColumn,
  Index,
} from 'typeorm';

export const ROLES = {
  USER: 'user',
} as const;

export type RoleName = ValueOf<typeof ROLES>;
export const DEFAULT_ROLE: RoleName = ROLES.USER;

@Entity('roles')
export class RoleEntity {
  @PrimaryGeneratedColumn('uuid', { primaryKeyConstraintName: 'pk_roles' })
  id!: string;

  @Index('idx_roles_name_unique', { unique: true })
  @Column({ type: 'varchar', length: 64 })
  name!: RoleName;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt!: Date;
}
