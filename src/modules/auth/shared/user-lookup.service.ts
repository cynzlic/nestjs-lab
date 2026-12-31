import { Injectable } from '@nestjs/common';
import {
  UsersService,
  type UserAccount,
  type UserCredentials,
} from '@/modules/users';
import { AuthAuditLogger } from './auth-audit.logger';
import { guardDatabase } from './database-transaction';

@Injectable()
export class UserLookupService {
  constructor(
    private readonly users: UsersService,
    private readonly audit: AuthAuditLogger,
  ) {}

  findAccountById(id: string): Promise<UserAccount | null> {
    return guardDatabase(() => this.users.findAccountById(id), this.audit);
  }

  findCredentialsByEmail(email: string): Promise<UserCredentials | null> {
    return guardDatabase(
      () => this.users.findCredentialsByEmail(email),
      this.audit,
    );
  }
}
