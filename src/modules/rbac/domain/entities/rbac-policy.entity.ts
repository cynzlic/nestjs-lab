import {
  Check,
  Column,
  Entity,
  PrimaryColumn,
  UpdateDateColumn,
} from 'typeorm';

export const RBAC_POLICY_ROW_ID = 1;

@Entity('rbac_policy')
@Check('chk_rbac_policy_singleton', `"id" = 1`)
export class RbacPolicyEntity {
  @PrimaryColumn({
    type: 'smallint',
    primaryKeyConstraintName: 'pk_rbac_policy',
  })
  id!: number;

  @Column({ type: 'bigint' })
  version!: string;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt!: Date;
}
