import { MigrationInterface, QueryRunner } from 'typeorm';

export class RbacPolicy1797984000000 implements MigrationInterface {
  name = 'RbacPolicy1797984000000';

  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `CREATE TABLE "rbac_policy" ("id" smallint NOT NULL, "version" bigint NOT NULL, "updated_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), CONSTRAINT "chk_rbac_policy_singleton" CHECK ("id" = 1), CONSTRAINT "pk_rbac_policy" PRIMARY KEY ("id"))`,
    );
    await queryRunner.query(
      `INSERT INTO "rbac_policy" ("id", "version") VALUES (1, 1)`,
    );
    await queryRunner.query(
      `CREATE TABLE "role_permissions" ("role_id" uuid NOT NULL, "permission" character varying(64) NOT NULL, "action" character varying(64) NOT NULL, "granted_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), CONSTRAINT "pk_role_permissions" PRIMARY KEY ("role_id", "permission", "action"))`,
    );
    await queryRunner.query(
      `ALTER TABLE "role_permissions" ADD CONSTRAINT "fk_role_permissions_role_id" FOREIGN KEY ("role_id") REFERENCES "roles"("id") ON DELETE CASCADE ON UPDATE NO ACTION`,
    );
    await queryRunner.query(
      `CREATE FUNCTION "rbac_policy_bump_version"() RETURNS trigger AS $$ BEGIN UPDATE "rbac_policy" SET "version" = "version" + 1, "updated_at" = now() WHERE "id" = 1; RETURN NULL; END; $$ LANGUAGE plpgsql`,
    );
    await queryRunner.query(
      `CREATE TRIGGER "trg_role_permissions_bump_policy" AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON "role_permissions" FOR EACH STATEMENT EXECUTE FUNCTION "rbac_policy_bump_version"()`,
    );
    await queryRunner.query(
      `INSERT INTO "role_permissions" ("role_id", "permission", "action") SELECT r."id", 'profile', 'read' FROM "roles" r WHERE r."name" = 'user'`,
    );
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `DROP TRIGGER "trg_role_permissions_bump_policy" ON "role_permissions"`,
    );
    await queryRunner.query(`DROP FUNCTION "rbac_policy_bump_version"()`);
    await queryRunner.query(
      `ALTER TABLE "role_permissions" DROP CONSTRAINT "fk_role_permissions_role_id"`,
    );
    await queryRunner.query(`DROP TABLE "role_permissions"`);
    await queryRunner.query(`DROP TABLE "rbac_policy"`);
  }
}
