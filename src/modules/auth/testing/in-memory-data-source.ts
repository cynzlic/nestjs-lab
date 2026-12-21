import { randomUUID } from 'crypto';
import { FindOperator, QueryFailedError } from 'typeorm';
import { UserEntity } from '@auth/domain/entities/user.entity';
import { LoginChallengeEntity } from '@auth/domain/entities/login-challenge.entity';
import { VerificationAttemptEntity } from '@auth/domain/entities/verification-attempt.entity';
import { RoleEntity } from '@/modules/rbac/domain/entities/role.entity';
import { UserRoleEntity } from '@/modules/rbac/domain/entities/user-role.entity';
import { RbacPolicyEntity } from '@/modules/rbac/domain/entities/rbac-policy.entity';
import { PermissionEntity } from '@/modules/rbac/domain/entities/permission.entity';
import { PermissionActionEntity } from '@/modules/rbac/domain/entities/permission-action.entity';
import { RoleGrantEntity } from '@/modules/rbac/domain/entities/role-grant.entity';
import { RoleGrantActionEntity } from '@/modules/rbac/domain/entities/role-grant-action.entity';

type EntityClass = abstract new () => object;
type Row = Record<string, unknown>;

interface FindOptions {
  where?: Row;
  select?: Record<string, boolean>;
  lock?: { mode: string };
  relations?: Record<string, boolean>;
}

interface ForeignKey {
  readonly child: string;
  readonly columns: readonly string[];
  readonly parent: string;
  readonly parentColumns: readonly string[];
  readonly onDelete: 'cascade' | 'restrict';
}

const TABLE_NAMES = new Map<EntityClass, string>([
  [UserEntity, 'users'],
  [LoginChallengeEntity, 'login_challenges'],
  [VerificationAttemptEntity, 'verification_attempts'],
  [RoleEntity, 'roles'],
  [UserRoleEntity, 'user_roles'],
  [RbacPolicyEntity, 'rbac_policy'],
  [PermissionEntity, 'permissions'],
  [PermissionActionEntity, 'permission_actions'],
  [RoleGrantEntity, 'role_grants'],
  [RoleGrantActionEntity, 'role_grant_actions'],
]);

const UNIQUE_KEYS: Readonly<Record<string, readonly (readonly string[])[]>> = {
  users: [['email']],
  roles: [['id'], ['name']],
  permissions: [['id'], ['name']],
  permission_actions: [['permissionId', 'action']],
  role_grants: [['id'], ['roleId', 'permissionId']],
  role_grant_actions: [['grantId', 'action']],
  user_roles: [['userId', 'roleId']],
};

const FOREIGN_KEYS: readonly ForeignKey[] = [
  {
    child: 'user_roles',
    columns: ['userId'],
    parent: 'users',
    parentColumns: ['id'],
    onDelete: 'cascade',
  },
  {
    child: 'user_roles',
    columns: ['roleId'],
    parent: 'roles',
    parentColumns: ['id'],
    onDelete: 'restrict',
  },
  {
    child: 'permission_actions',
    columns: ['permissionId'],
    parent: 'permissions',
    parentColumns: ['id'],
    onDelete: 'cascade',
  },
  {
    child: 'role_grants',
    columns: ['roleId'],
    parent: 'roles',
    parentColumns: ['id'],
    onDelete: 'restrict',
  },
  {
    child: 'role_grants',
    columns: ['permissionId'],
    parent: 'permissions',
    parentColumns: ['id'],
    onDelete: 'restrict',
  },
  {
    child: 'role_grant_actions',
    columns: ['grantId', 'permissionId'],
    parent: 'role_grants',
    parentColumns: ['id', 'permissionId'],
    onDelete: 'cascade',
  },
  {
    child: 'role_grant_actions',
    columns: ['permissionId', 'action'],
    parent: 'permission_actions',
    parentColumns: ['permissionId', 'action'],
    onDelete: 'restrict',
  },
];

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

function matchesValue(actual: unknown, expected: unknown): boolean {
  if (!(expected instanceof FindOperator)) {
    return actual === expected;
  }
  if (expected.type === 'isNull') {
    return actual === null;
  }
  if (expected.type === 'in') {
    return (expected.value as unknown as unknown[]).includes(actual);
  }
  return true;
}

function matches(row: Row, where: Row = {}): boolean {
  return Object.entries(where).every(([key, expected]) =>
    matchesValue(row[key], expected),
  );
}

function sameKey(
  a: Row,
  aColumns: readonly string[],
  b: Row,
  bColumns: readonly string[],
): boolean {
  return aColumns.every((column, index) => a[column] === b[bColumns[index]]);
}

function constraintError(table: string, code: string): QueryFailedError {
  return new QueryFailedError(`INSERT INTO "${table}"`, [], {
    code,
  } as unknown as Error);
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
    find: (entity: EntityClass, options: FindOptions = {}) =>
      this.find(entity, options),
    count: (entity: EntityClass, options: FindOptions = {}) =>
      this.count(entity, options),
    save: (entity: EntityClass, value: object) => this.save(entity, value),
    insert: (entity: EntityClass, value: object | object[]) =>
      this.insert(entity, value),
    update: (entity: EntityClass, where: Row, changes: Row) =>
      this.update(entity, where, changes),
    delete: (entity: EntityClass, where: Row) => this.delete(entity, where),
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
      find: (options: FindOptions = {}) => this.find(entity, options),
      count: (options: FindOptions = {}) => this.count(entity, options),
      update: (where: Row, changes: Row) => this.update(entity, where, changes),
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

  private count(entity: EntityClass, options: FindOptions) {
    this.throwPendingFailure();
    return Promise.resolve(
      this.rows(entity).filter((r) => matches(r, options.where)).length,
    );
  }

  private save(entity: EntityClass, value: object) {
    this.throwPendingFailure();
    const table = this.rows(entity);
    const row = value as Row;
    row.id ??= randomUUID();
    row.createdAt ??= new Date();
    const index = table.findIndex((r) => r.id === row.id);
    this.assertUnique(tableOf(entity), row, table[index]);
    if (index === -1) {
      table.push(clone(value) as Row);
    } else {
      table[index] = clone(value) as Row;
    }
    return Promise.resolve(value);
  }

  private insert(entity: EntityClass, value: object | object[]) {
    this.throwPendingFailure();
    const name = tableOf(entity);
    const values = (Array.isArray(value) ? value : [value]) as Row[];
    const table = this.rows(entity);
    for (const row of values) {
      if (row.id !== undefined && table.some((r) => r.id === row.id)) {
        throw constraintError(name, '23505');
      }
      this.assertUnique(name, row);
      this.assertReferences(name, row);
      table.push(clone(row));
    }
    return Promise.resolve({
      identifiers: values.map((row) => ({ id: row.id })),
    });
  }

  private update(entity: EntityClass, where: Row, changes: Row) {
    this.throwPendingFailure();
    const name = tableOf(entity);
    const targets = this.rows(entity).filter((r) => matches(r, where));
    for (const row of targets) {
      const next = { ...row, ...changes };
      this.assertUnique(name, next, row);
      Object.assign(row, changes);
    }
    return Promise.resolve({ affected: targets.length });
  }

  private delete(entity: EntityClass, where: Row) {
    this.throwPendingFailure();
    const name = tableOf(entity);
    const targets = this.rows(entity).filter((r) => matches(r, where));
    this.removeRows(name, targets);
    return Promise.resolve({ affected: targets.length });
  }

  private removeRows(name: string, targets: Row[]): void {
    if (targets.length === 0) {
      return;
    }
    for (const key of FOREIGN_KEYS.filter((fk) => fk.parent === name)) {
      const children = this.table(key.child).filter((child) =>
        targets.some((parent) =>
          sameKey(child, key.columns, parent, key.parentColumns),
        ),
      );
      if (children.length > 0 && key.onDelete === 'restrict') {
        throw constraintError(key.child, '23503');
      }
      this.removeRows(key.child, children);
    }
    this.tables.set(
      name,
      this.table(name).filter((row) => !targets.includes(row)),
    );
  }

  private assertUnique(name: string, row: Row, self?: Row): void {
    for (const columns of UNIQUE_KEYS[name] ?? []) {
      const clash = this.table(name).some(
        (other) => other !== self && sameKey(other, columns, row, columns),
      );
      if (clash) {
        throw constraintError(name, '23505');
      }
    }
  }

  private assertReferences(name: string, row: Row): void {
    for (const key of FOREIGN_KEYS.filter((fk) => fk.child === name)) {
      const exists = this.table(key.parent).some((parent) =>
        sameKey(row, key.columns, parent, key.parentColumns),
      );
      if (!exists) {
        throw constraintError(name, '23503');
      }
    }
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
    return this.table(tableOf(entity));
  }

  private table(name: string): Row[] {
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
