import {
  Column,
  Entity,
  Index,
  JoinColumn,
  ManyToOne,
  PrimaryColumn,
  Unique,
} from 'typeorm';
import { PermissionEntity } from './permission.entity';
import { RoleEntity } from './role.entity';

@Entity('role_grants')
@Unique('uq_role_grants_role_permission', ['roleId', 'permissionId'])
@Unique('uq_role_grants_id_permission', ['id', 'permissionId'])
export class RoleGrantEntity {
  @PrimaryColumn({ type: 'uuid', primaryKeyConstraintName: 'pk_role_grants' })
  id!: string;

  @Column({ name: 'role_id', type: 'uuid' })
  roleId!: string;

  @Index('idx_role_grants_permission_id')
  @Column({ name: 'permission_id', type: 'uuid' })
  permissionId!: string;

  @Column({ name: 'all_actions', type: 'boolean' })
  allActions!: boolean;

  @Column({ name: 'created_at', type: 'timestamptz', default: () => 'now()' })
  createdAt!: Date;

  @Column({ name: 'updated_at', type: 'timestamptz', default: () => 'now()' })
  updatedAt!: Date;

  @ManyToOne(() => RoleEntity, { onDelete: 'RESTRICT' })
  @JoinColumn({
    name: 'role_id',
    foreignKeyConstraintName: 'fk_role_grants_role_id',
  })
  role?: RoleEntity;

  @ManyToOne(() => PermissionEntity, { onDelete: 'RESTRICT' })
  @JoinColumn({
    name: 'permission_id',
    foreignKeyConstraintName: 'fk_role_grants_permission_id',
  })
  permission?: PermissionEntity;
}
