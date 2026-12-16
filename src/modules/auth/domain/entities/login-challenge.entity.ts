import {
  Column,
  CreateDateColumn,
  Entity,
  Index,
  JoinColumn,
  ManyToOne,
  PrimaryColumn,
} from 'typeorm';
import type { ValueOf } from '@/common/types';
import { UserEntity } from './user.entity';
import {
  VERIFICATION_METHODS,
  type VerificationMethod,
} from './verification-attempt.entity';

export const LOGIN_CHALLENGE_CONSUMED_REASONS = {
  CONFIRMED: 'confirmed',
  REPLACED: 'replaced',
  ATTEMPTS_EXHAUSTED: 'attempts_exhausted',
  USER_INACTIVE: 'user_inactive',
} as const;

export type LoginChallengeConsumedReason = ValueOf<
  typeof LOGIN_CHALLENGE_CONSUMED_REASONS
>;

@Entity('login_challenges')
@Index('uq_login_challenges_active_user_id', ['userId'], {
  unique: true,
  where: '"consumed_at" IS NULL',
})
export class LoginChallengeEntity {
  @PrimaryColumn('uuid', { primaryKeyConstraintName: 'pk_login_challenges' })
  id!: string;

  @Index('idx_login_challenges_user_id')
  @Column({ name: 'user_id', type: 'uuid' })
  userId!: string;

  @ManyToOne(() => UserEntity, { onDelete: 'CASCADE' })
  @JoinColumn({
    name: 'user_id',
    foreignKeyConstraintName: 'fk_login_challenges_user_id',
  })
  user!: UserEntity;

  @Column({
    type: 'enum',
    enum: VERIFICATION_METHODS,
    enumName: 'login_challenges_method_enum',
  })
  method!: VerificationMethod;

  @Column({ name: 'secret_hash', type: 'varchar', length: 64 })
  secretHash!: string;

  @Column({ type: 'int', default: 0 })
  attempts!: number;

  @Column({ name: 'last_sent_at', type: 'timestamptz' })
  lastSentAt!: Date;

  @Column({ name: 'consumed_at', type: 'timestamptz', nullable: true })
  consumedAt!: Date | null;

  @Column({
    name: 'consumed_reason',
    type: 'enum',
    enum: LOGIN_CHALLENGE_CONSUMED_REASONS,
    enumName: 'login_challenges_consumed_reason_enum',
    nullable: true,
  })
  consumedReason!: LoginChallengeConsumedReason | null;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt!: Date;
}
