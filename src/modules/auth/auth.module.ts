import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { RbacModule } from '@/modules/rbac';
import { UsersModule } from '@/modules/users';
import { AuthAuditLogger } from './shared/auth-audit.logger';
import { PasswordHasher } from './shared/password-hasher';
import { UserLookupService } from './shared/user-lookup.service';
import { AuditedThrottlerGuard } from './guards/audited-throttler.guard';
import { CsrfGuard } from './guards/csrf.guard';
import { AuthMailer } from './mail/auth-mailer';
import { HmacSecretService } from './registration/hmac-secret.service';
import { RegistrationController } from './registration/registration.controller';
import { RegistrationService } from './registration/registration.service';
import { RegistrationThrottlerGuard } from './registration/registration-throttler.guard';
import { VerificationAttemptEntity } from './registration/verification-attempt.entity';
import { VerificationDispatchService } from './registration/verification-dispatch.service';
import { VerificationPolicy } from './registration/verification.policy';
import { VerificationService } from './registration/verification.service';
import { LoginChallengeEntity } from './login/login-challenge.entity';
import { LoginChallengePolicy } from './login/login-challenge.policy';
import { LoginChallengeSecretService } from './login/login-challenge-secret.service';
import { LoginChallengeService } from './login/login-challenge.service';
import { LoginController } from './login/login.controller';
import { LoginFailureLimiter } from './login/login-failure.limiter';
import { LoginService } from './login/login.service';
import { AccessTokenGuard } from './session/access-token.guard';
import { AuthCookieService } from './session/auth-cookie.service';
import { CurrentUserService } from './session/current-user.service';
import { JwtTokenService } from './session/jwt-token.service';
import { SessionAccessService } from './session/session-access.service';
import { SessionController } from './session/session.controller';
import { SessionLifecycleService } from './session/session-lifecycle.service';
import { AuthKeysReadinessIndicator } from './config/auth-keys.readiness';

@Module({
  imports: [
    TypeOrmModule.forFeature([VerificationAttemptEntity, LoginChallengeEntity]),
    UsersModule,
    RbacModule,
  ],
  controllers: [RegistrationController, LoginController, SessionController],
  providers: [
    AuthAuditLogger,
    PasswordHasher,
    AuthMailer,
    UserLookupService,
    AuditedThrottlerGuard,
    CsrfGuard,
    VerificationPolicy,
    HmacSecretService,
    VerificationDispatchService,
    RegistrationService,
    VerificationService,
    RegistrationThrottlerGuard,
    LoginChallengePolicy,
    LoginChallengeSecretService,
    LoginFailureLimiter,
    LoginChallengeService,
    LoginService,
    JwtTokenService,
    SessionAccessService,
    SessionLifecycleService,
    CurrentUserService,
    AuthCookieService,
    AccessTokenGuard,
    AuthKeysReadinessIndicator,
  ],
  exports: [
    AccessTokenGuard,
    SessionAccessService,
    CsrfGuard,
    AuthAuditLogger,
    AuthKeysReadinessIndicator,
  ],
})
export class AuthModule {}
