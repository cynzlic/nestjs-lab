import type { QueryRunner } from 'typeorm';
import { RbacAdmin1798070400000 } from '@/database/migrations/1798070400000-RbacAdmin';

function recorder() {
  const statements: string[] = [];
  const runner = {
    query: jest.fn((sql: string) => {
      statements.push(sql);
      return Promise.resolve([]);
    }),
  } as unknown as QueryRunner;
  return { statements, runner };
}

describe('RbacAdmin1798070400000 migration', () => {
  it('drops legacy role_permissions without carrying rows into the new model', async () => {
    const { statements, runner } = recorder();
    await new RbacAdmin1798070400000().up(runner);

    const inserts = statements.filter((sql) => sql.startsWith('INSERT'));
    expect(inserts).toEqual([]);
    expect(statements).toContain(`DROP TABLE "role_permissions"`);
    expect(statements.some((sql) => sql.includes('"version" + 1'))).toBe(true);
    expect(
      statements.some((sql) =>
        sql.includes(
          `FOREIGN KEY ("permission_id", "action") REFERENCES "permission_actions"("permission_id", "action") ON DELETE RESTRICT`,
        ),
      ),
    ).toBe(true);
  });

  it('restores the legacy profile@read grant on rollback', async () => {
    const { statements, runner } = recorder();
    await new RbacAdmin1798070400000().down(runner);

    const restore = statements.findIndex((sql) =>
      sql.includes(`'profile', 'read'`),
    );
    const createTable = statements.findIndex((sql) =>
      sql.startsWith(`CREATE TABLE "role_permissions"`),
    );
    const dropGrants = statements.indexOf(`DROP TABLE "role_grants"`);
    expect(createTable).toBeGreaterThanOrEqual(0);
    expect(restore).toBeGreaterThan(createTable);
    expect(restore).toBeLessThan(dropGrants);
  });
});
