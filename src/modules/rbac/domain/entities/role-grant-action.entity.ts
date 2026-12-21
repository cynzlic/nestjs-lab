import { Column, Entity, Index, PrimaryColumn } from 'typeorm';

@Entity('role_grant_actions')
@Index('idx_role_grant_actions_permission_action', ['permissionId', 'action'])
export class RoleGrantActionEntity {
  @PrimaryColumn({
    name: 'grant_id',
    type: 'uuid',
    primaryKeyConstraintName: 'pk_role_grant_actions',
  })
  grantId!: string;

  @Column({ name: 'permission_id', type: 'uuid' })
  permissionId!: string;

  @PrimaryColumn({
    type: 'varchar',
    length: 64,
    primaryKeyConstraintName: 'pk_role_grant_actions',
  })
  action!: string;
}
