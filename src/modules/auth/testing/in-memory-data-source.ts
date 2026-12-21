import { randomUUID } from 'crypto';
import { FindOperator, QueryFailedError } from 'typeorm';
import { UserEntity } from '@auth/domain/entities/user.entity';
import { LoginChallengeEntity } from '@auth/domain/entities/login-challenge.entity';
import { VerificationAttemptEntity } from '@auth/domain/entities/verification-attempt.entity';
import { RoleEntity } from '@/modules/rbac/domain/entities/role.entity';
import { UserRoleEntity } from '@/modules/rbac/domain/entities/user-role.entity';
import { RolePermissionEntity } from '@/modules/rbac/domain/entities/role-permission.entity';
import { RbacPolicyEntity } from '@/modules/rbac/domain/entities/rbac-policy.entity';

type EntityClass = abstract new () => object;
type Row = Record<string, unknown>;

interface FindOptions {
  where?: Row;
  select?: Record<string, boolean>;
  lock?: { mode: string };
  relations?: Record<string, boolean>;
}

const TABLE_NAMES = new Map<EntityClass, string>([
  [UserEntity, 'users'],
  [LoginChallengeEntity, 'login_challenges'],
  [VerificationAttemptEntity, 'verification_attempts'],
  [RoleEntity, 'roles'],
  [UserRoleEntity, 'user_roles'],
  [RolePermissionEntity, 'role_permissions'],
  [RbacPolicyEntity, 'rbac_policy'],
]);

function tableOf(entity: EntityClass): string {
  const name = TABLE_NAMES.get(entity);
  if (!name) {
    throw new Error(`InMemoryDataSource: unsupported entity ${entity.name}`);
  }
  return name;
}

function clone<T extends object>(row: T): T {
  return Object.assign(
    Object.create(Object.getPrototypeOf(row) as object) as T,
    structuredClone({ ...row }),
  );
}

function matches(row: Row, where: Row = {}): boolean {
  return Object.entries(where).every(([key, expected]) => {
    if (expected instanceof FindOperator) {
      return expected.type === 'isNull' ? row[key] === null : true;
    }
    return row[key] === expected;
  });
}

export class InMemoryDataSource {
  readonly options = { type: 'postgres' };
  readonly entityMetadatas: unknown[] = [];
  readonly lockLog: string[] = [];
  transactionCount = 0;
  private tables = new Map<string, Row[]>();
  private pendingFailure: Error | null = null;

  readonly manager = {
    findOne: (entity: EntityClass, options: FindOptions) =>
      this.findOne(entity, options),
    find: (entity: EntityClass, options: FindOptions) =>
      this.find(entity, options),
    save: (entity: EntityClass, value: object) => this.save(entity, value),
    insert: (entity: EntityClass, value: object) => this.insert(entity, value),
    create: <T extends object>(entity: new () => T, plain: Partial<T>): T =>
      Object.assign(new entity(), plain),
    createQueryBuilder: () => this.insertBuilder(),
  };

  seed<T extends object>(entity: EntityClass, rows: T[]): void {
    const table = this.rows(entity);
    for (const row of rows) {
      table.push(clone(row) as Row);
    }
  }

  all<T extends object>(entity: abstract new () => T): T[] {
    return this.rows(entity).map((row) => clone(row) as T);
  }

  clear(entity: EntityClass): void {
    this.tables.set(tableOf(entity), []);
  }

  failNext(error: Error): void {
    this.pendingFailure = error;
  }

  async transaction<T>(
    work: (manager: InMemoryDataSource['manager']) => Promise<T>,
  ): Promise<T> {
    this.throwPendingFailure();
    this.transactionCount += 1;
    const snapshot = new Map(
      [...this.tables].map(([name, rows]) => [name, rows.map((r) => clone(r))]),
    );
    try {
      return await work(this.manager);
    } catch (error) {
      this.tables = snapshot;
      throw error;
    }
  }

  getRepository(entity: EntityClass) {
    return {
      findOne: (options: FindOptions) => this.findOne(entity, options),
      find: (options: FindOptions) => this.find(entity, options),
      update: (where: Row, changes: Row) => {
        this.throwPendingFailure();
        for (const row of this.rows(entity).filter((r) => matches(r, where))) {
          Object.assign(row, changes);
        }
        return Promise.resolve({ affected: 1 });
      },
    };
  }

  private findOne(entity: EntityClass, options: FindOptions) {
    this.throwPendingFailure();
    const row = this.rows(entity).find((r) => matches(r, options.where));
    if (row && options.lock) {
      this.lockLog.push(`${tableOf(entity)}:${String(row.id)}`);
    }
    return Promise.resolve(row ? this.project(row, options) : null);
  }

  private find(entity: EntityClass, options: FindOptions) {
    this.throwPendingFailure();
    const rows = this.rows(entity).filter((r) => matches(r, options.where));
    return Promise.resolve(rows.map((row) => this.withRelations(entity, row)));
  }

  private save(entity: EntityClass, value: object) {
    const table = this.rows(entity);
    const row = value as Row;
    row.id ??= randomUUID();
    row.createdAt ??= new Date();
    this.assertUniqueEmail(entity, row);
    const index = table.findIndex((r) => r.id === row.id);
    if (index === -1) {
      table.push(clone(value) as Row);
    } else {
      table[index] = clone(value) as Row;
    }
    return Promise.resolve(value);
  }

  private insert(entity: EntityClass, value: object) {
    const table = this.rows(entity);
    if (table.some((r) => r.id === (value as Row).id)) {
      throw new Error('duplicate key value violates unique constraint');
    }
    table.push(clone(value) as Row);
    return Promise.resolve({ identifiers: [{ id: (value as Row).id }] });
  }

  private insertBuilder() {
    let target: EntityClass | null = null;
    let values: Row = {};
    const builder = {
      insert: () => builder,
      into: (entity: EntityClass) => {
        target = entity;
        return builder;
      },
      values: (row: Row) => {
        values = row;
        return builder;
      },
      orIgnore: () => builder,
      execute: () => {
        this.throwPendingFailure();
        if (!target) {
          throw new Error('InMemoryDataSource: insert target missing');
        }
        const table = this.rows(target);
        const exists = table.some((r) =>
          Object.entries(values).every(([key, value]) => r[key] === value),
        );
        if (!exists) {
          table.push({ ...values });
        }
        return Promise.resolve({ identifiers: [] });
      },
    };
    return builder;
  }

  private assertUniqueEmail(entity: EntityClass, row: Row): void {
    if (entity !== UserEntity) {
      return;
    }
    const taken = this.rows(entity).some(
      (r) => r.email === row.email && r.id !== row.id,
    );
    if (taken) {
      throw new QueryFailedError('INSERT INTO "users"', [], {
        code: '23505',
      } as unknown as Error);
    }
  }

  private project(row: Row, options: FindOptions): object {
    const copy = clone(row);
    if (!options.select) {
      return copy;
    }
    return Object.fromEntries(
      Object.keys(options.select).map((key) => [key, copy[key]]),
    );
  }

  private withRelations(entity: EntityClass, row: Row): object {
    const copy = clone(row);
    if (entity === UserRoleEntity) {
      copy.role = this.rows(RoleEntity).find((r) => r.id === row.roleId);
    }
    return copy;
  }

  private rows(entity: EntityClass): Row[] {
    const name = tableOf(entity);
    let table = this.tables.get(name);
    if (!table) {
      table = [];
      this.tables.set(name, table);
    }
    return table;
  }

  private throwPendingFailure(): void {
    if (this.pendingFailure) {
      const error = this.pendingFailure;
      this.pendingFailure = null;
      throw error;
    }
  }
}
