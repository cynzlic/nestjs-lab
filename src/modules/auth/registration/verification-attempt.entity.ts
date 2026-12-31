import {
  Entity,
  PrimaryGeneratedColumn,
  Column,
  CreateDateColumn,
  Index,
} from 'typeorm';
import {
  VERIFICATION_METHODS,
  type VerificationMethod,
} from '../shared/verification-method';

@Entity('verification_attempts')
export class VerificationAttemptEntity {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @Index('idx_verification_attempts_user_id')
  @Column({ name: 'user_id', type: 'uuid' })
  userId!: string;

  @Column({ type: 'enum', enum: VERIFICATION_METHODS })
  method!: VerificationMethod;

  @Index('idx_verification_secret_hmac')
  @Column({ name: 'secret_hmac', type: 'varchar', length: 64 })
  secretHmac!: string;

  @Column({ name: 'failed_attempts', type: 'int', default: 0 })
  failedAttempts!: number;

  @Column({ name: 'max_attempts', type: 'int', default: 5 })
  maxAttempts!: number;

  @Column({ name: 'expires_at', type: 'timestamptz' })
  expiresAt!: Date;

  @Column({ name: 'consumed_at', type: 'timestamptz', nullable: true })
  consumedAt!: Date | null;

  @Column({ name: 'last_sent_at', type: 'timestamptz', nullable: true })
  lastSentAt!: Date | null;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt!: Date;
}
