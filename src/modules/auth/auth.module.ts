import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { UserEntity } from './domain/entities/user.entity';
import { VerificationAttemptEntity } from './domain/entities/verification-attempt.entity';
import { VerificationPolicy } from './domain/policies/verification.policy';
import { LoginChallengeEntity } from './domain/entities/login-challenge.entity';
import { LoginChallengePolicy } from './domain/policies/login-challenge.policy';
import { LoginController } from './presentation/http/login.controller';
import { LoginService } from './application/services/login.service';
import { LoginChallengeService } from './application/services/login-challenge.service';
import { LOGIN_CHALLENGE_SECRET_PORT } from './application/ports/login-challenge-secret.port';
import { LOGIN_MAIL_SENDER_PORT } from './application/ports/login-mail-sender.port';
import { LoginChallengeSecretService } from './infrastructure/crypto/login-challenge-secret.service';
import { SessionLifecycleService } from './application/services/session-lifecycle.service';
import { LOGIN_FAILURE_LIMITER_PORT } from './application/ports/login-failure-limiter.port';
import { InMemoryLoginFailureLimiter } from './infrastructure/rate-limit/in-memory-login-failure.limiter';
import { AuditedThrottlerGuard } from './presentation/http/guards/audited-throttler.guard';
import { RegistrationThrottlerGuard } from './presentation/http/guards/registration-throttler.guard';
import { RegistrationController } from './presentation/http/registration.controller';
import { SessionController } from './presentation/http/session.controller';
import { AuthCookieService } from './presentation/http/cookies/auth-cookie.service';
import { CsrfGuard } from './presentation/http/guards/csrf.guard';
import { CsrfOriginVerifier } from './presentation/http/csrf/csrf-origin.verifier';
import { RegistrationService } from './application/services/registration.service';
import { VerificationService } from './application/services/verification.service';
import { VerificationDispatchService } from './application/services/verification-dispatch.service';
import { UserLookupService } from './application/services/user-lookup.service';
import { SessionAccessService } from './application/services/session-access.service';
import { CurrentUserService } from './application/services/current-user.service';
import { HmacSecretService } from './infrastructure/crypto/hmac-secret.service';
import { JwtTokenService } from './infrastructure/crypto/jwt-token.service';
import { StructuredAuthAuditLogger } from './infrastructure/audit/structured-auth-audit.logger';
import { HMAC_SECRET_PORT } from './application/ports/hmac-secret.port';
import { PASSWORD_HASHER_PORT } from './application/ports/password-hasher.port';
import { MAIL_SENDER_PORT } from './application/ports/mail-sender.port';
import { AUTH_TOKEN_PORT } from './application/ports/auth-token.port';
import { AUTH_AUDIT_PORT } from './application/ports/auth-audit.port';
import { Argon2PasswordHasher } from './infrastructure/crypto/argon2-password.hasher';
import { NodemailerMailSender } from './infrastructure/mail/nodemailer-mail.sender';
import { ROLE_ASSIGNER_PORT } from './application/ports/role-assigner.port';
import { RbacModule } from '@/modules/rbac/rbac.module';
import { RoleAssignmentService } from '@/modules/rbac/application/services/role-assignment.service';

@Module({
  imports: [
    TypeOrmModule.forFeature([
      UserEntity,
      VerificationAttemptEntity,
      LoginChallengeEntity,
    ]),
    RbacModule,
  ],
  controllers: [RegistrationController, LoginController, SessionController],
  providers: [
    VerificationPolicy,
    LoginChallengePolicy,
    LoginService,
    LoginChallengeService,
    {
      provide: LOGIN_CHALLENGE_SECRET_PORT,
      useClass: LoginChallengeSecretService,
    },
    { provide: LOGIN_MAIL_SENDER_PORT, useExisting: MAIL_SENDER_PORT },
    RegistrationService,
    VerificationService,
    VerificationDispatchService,
    UserLookupService,
    SessionAccessService,
    SessionLifecycleService,
    CurrentUserService,
    AuditedThrottlerGuard,
    RegistrationThrottlerGuard,
    {
      provide: LOGIN_FAILURE_LIMITER_PORT,
      useClass: InMemoryLoginFailureLimiter,
    },
    AuthCookieService,
    CsrfOriginVerifier,
    CsrfGuard,
    { provide: HMAC_SECRET_PORT, useClass: HmacSecretService },
    { provide: PASSWORD_HASHER_PORT, useClass: Argon2PasswordHasher },
    { provide: MAIL_SENDER_PORT, useClass: NodemailerMailSender },
    { provide: ROLE_ASSIGNER_PORT, useExisting: RoleAssignmentService },
    { provide: AUTH_TOKEN_PORT, useClass: JwtTokenService },
    { provide: AUTH_AUDIT_PORT, useClass: StructuredAuthAuditLogger },
  ],
  exports: [
    SessionAccessService,
    CsrfOriginVerifier,
    CsrfGuard,
    AUTH_AUDIT_PORT,
  ],
})
export class AuthModule {}
