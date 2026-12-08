import { Module } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { TypeOrmModule } from '@nestjs/typeorm';
import { UserEntity } from './domain/entities/user.entity';
import { VerificationAttemptEntity } from './domain/entities/verification-attempt.entity';
import { VerificationPolicy } from './domain/policies/verification.policy';
import { RegistrationController } from './presentation/http/registration.controller';
import { RegistrationService } from './application/services/registration.service';
import { VerificationService } from './application/services/verification.service';
import { HmacSecretService } from './infrastructure/crypto/hmac-secret.service';
import { HMAC_SECRET_PORT } from './application/ports/hmac-secret.port';
import { PASSWORD_HASHER_PORT } from './application/ports/password-hasher.port';
import { MAIL_SENDER_PORT } from './application/ports/mail-sender.port';
import { Argon2PasswordHasher } from './infrastructure/crypto/argon2-password.hasher';
import { NodemailerMailSender } from './infrastructure/mail/nodemailer-mail.sender';

@Module({
  imports: [
    ConfigModule,
    TypeOrmModule.forFeature([UserEntity, VerificationAttemptEntity]),
  ],
  controllers: [RegistrationController],
  providers: [
    VerificationPolicy,
    RegistrationService,
    VerificationService,
    HmacSecretService,
    { provide: HMAC_SECRET_PORT, useClass: HmacSecretService },
    { provide: PASSWORD_HASHER_PORT, useClass: Argon2PasswordHasher },
    { provide: MAIL_SENDER_PORT, useClass: NodemailerMailSender },
  ],
  exports: [],
})
export class AuthModule {}
