import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { UserEntity } from './domain/entities/user.entity';
import { VerificationAttemptEntity } from './domain/entities/verification_attempts.entity';
import { RegistrationController } from './presentation/http/registration.controller';
import { RegistrationService } from './application/services/registration.service';
import { VerificationService } from './application/services/verification.service';
@Module({
  imports: [TypeOrmModule.forFeature([UserEntity, VerificationAttemptEntity])],
  controllers: [RegistrationController],
  providers: [RegistrationService, VerificationService],
  exports: [],
})
export class AuthModule {}
