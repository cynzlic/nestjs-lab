import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { UserEntity } from './domain/entities/user.entity';
import { VerificationAttemptEntity } from './domain/entities/verification-attempt.entity';
import { VerificationPolicy } from './domain/policies/verification.policy';
import { RegistrationController } from './presentation/http/registration.controller';
import { RegistrationService } from './application/services/registration.service';
import { VerificationService } from './application/services/verification.service';
import { VerificationDispatchService } from './application/services/verification-dispatch.service';
import { HmacSecretService } from './infrastructure/crypto/hmac-secret.service';
import { HMAC_SECRET_PORT } from './application/ports/hmac-secret.port';
import { PASSWORD_HASHER_PORT } from './application/ports/password-hasher.port';
import { MAIL_SENDER_PORT } from './application/ports/mail-sender.port';
import { Argon2PasswordHasher } from './infrastructure/crypto/argon2-password.hasher';
import { NodemailerMailSender } from './infrastructure/mail/nodemailer-mail.sender';
import { ROLE_ASSIGNER_PORT } from './application/ports/role-assigner.port';
import { RbacModule } from '@/modules/rbac/rbac.module';
import { RoleAssignmentService } from '@/modules/rbac/application/services/role-assignment.service';

@Module({
  imports: [
    TypeOrmModule.forFeature([UserEntity, VerificationAttemptEntity]),
    RbacModule,
  ],
  controllers: [RegistrationController],
  providers: [
    VerificationPolicy,
    RegistrationService,
    VerificationService,
    VerificationDispatchService,
    { provide: HMAC_SECRET_PORT, useClass: HmacSecretService },
    { provide: PASSWORD_HASHER_PORT, useClass: Argon2PasswordHasher },
    { provide: MAIL_SENDER_PORT, useClass: NodemailerMailSender },
    { provide: ROLE_ASSIGNER_PORT, useExisting: RoleAssignmentService },
  ],
})
export class AuthModule {}
