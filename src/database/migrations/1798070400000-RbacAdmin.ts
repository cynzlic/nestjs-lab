import { MigrationInterface, QueryRunner } from 'typeorm';

export class RbacAdmin1798070400000 implements MigrationInterface {
  name = 'RbacAdmin1798070400000';

  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `ALTER TABLE "roles" ADD "description" character varying(500)`,
    );
    await queryRunner.query(
      `ALTER TABLE "roles" ADD "updated_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now()`,
    );
    await queryRunner.query(
      `CREATE TABLE "permissions" ("id" uuid NOT NULL DEFAULT uuid_generate_v4(), "name" character varying(64) NOT NULL, "description" character varying(500), "created_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), "updated_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), CONSTRAINT "pk_permissions" PRIMARY KEY ("id"))`,
    );
    await queryRunner.query(
      `CREATE UNIQUE INDEX "idx_permissions_name_unique" ON "permissions" ("name") `,
    );
    await queryRunner.query(
      `CREATE TABLE "permission_actions" ("permission_id" uuid NOT NULL, "action" character varying(64) NOT NULL, CONSTRAINT "pk_permission_actions" PRIMARY KEY ("permission_id", "action"), CONSTRAINT "fk_permission_actions_permission_id" FOREIGN KEY ("permission_id") REFERENCES "permissions"("id") ON DELETE CASCADE ON UPDATE NO ACTION)`,
    );
    await queryRunner.query(
      `CREATE TABLE "role_grants" ("id" uuid NOT NULL DEFAULT uuid_generate_v4(), "role_id" uuid NOT NULL, "permission_id" uuid NOT NULL, "all_actions" boolean NOT NULL, "created_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), "updated_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), CONSTRAINT "pk_role_grants" PRIMARY KEY ("id"), CONSTRAINT "uq_role_grants_role_permission" UNIQUE ("role_id", "permission_id"), CONSTRAINT "uq_role_grants_id_permission" UNIQUE ("id", "permission_id"), CONSTRAINT "fk_role_grants_role_id" FOREIGN KEY ("role_id") REFERENCES "roles"("id") ON DELETE RESTRICT ON UPDATE NO ACTION, CONSTRAINT "fk_role_grants_permission_id" FOREIGN KEY ("permission_id") REFERENCES "permissions"("id") ON DELETE RESTRICT ON UPDATE NO ACTION)`,
    );
    await queryRunner.query(
      `CREATE INDEX "idx_role_grants_permission_id" ON "role_grants" ("permission_id") `,
    );
    await queryRunner.query(
      `CREATE TABLE "role_grant_actions" ("grant_id" uuid NOT NULL, "permission_id" uuid NOT NULL, "action" character varying(64) NOT NULL, CONSTRAINT "pk_role_grant_actions" PRIMARY KEY ("grant_id", "action"), CONSTRAINT "fk_role_grant_actions_grant" FOREIGN KEY ("grant_id", "permission_id") REFERENCES "role_grants"("id", "permission_id") ON DELETE CASCADE ON UPDATE NO ACTION, CONSTRAINT "fk_role_grant_actions_permission_action" FOREIGN KEY ("permission_id", "action") REFERENCES "permission_actions"("permission_id", "action") ON DELETE RESTRICT ON UPDATE NO ACTION)`,
    );
    await queryRunner.query(
      `CREATE INDEX "idx_role_grant_actions_permission_action" ON "role_grant_actions" ("permission_id", "action") `,
    );
    await queryRunner.query(
      `ALTER TABLE "user_roles" DROP CONSTRAINT "fk_user_roles_role_id"`,
    );
    await queryRunner.query(
      `ALTER TABLE "user_roles" ADD CONSTRAINT "fk_user_roles_role_id" FOREIGN KEY ("role_id") REFERENCES "roles"("id") ON DELETE RESTRICT ON UPDATE NO ACTION`,
    );

    await queryRunner.query(
      `INSERT INTO "permissions" ("name") SELECT DISTINCT rp."permission" FROM "role_permissions" rp WHERE rp."permission" <> 'profile'`,
    );
    await queryRunner.query(
      `INSERT INTO "permission_actions" ("permission_id", "action") SELECT DISTINCT p."id", rp."action" FROM "role_permissions" rp JOIN "permissions" p ON p."name" = rp."permission"`,
    );
    await queryRunner.query(
      `INSERT INTO "role_grants" ("role_id", "permission_id", "all_actions") SELECT DISTINCT rp."role_id", p."id", false FROM "role_permissions" rp JOIN "permissions" p ON p."name" = rp."permission"`,
    );
    await queryRunner.query(
      `INSERT INTO "role_grant_actions" ("grant_id", "permission_id", "action") SELECT g."id", g."permission_id", rp."action" FROM "role_permissions" rp JOIN "permissions" p ON p."name" = rp."permission" JOIN "role_grants" g ON g."role_id" = rp."role_id" AND g."permission_id" = p."id"`,
    );

    await queryRunner.query(
      `DROP TRIGGER "trg_role_permissions_bump_policy" ON "role_permissions"`,
    );
    await queryRunner.query(`DROP FUNCTION "rbac_policy_bump_version"()`);
    await queryRunner.query(`DROP TABLE "role_permissions"`);
    await queryRunner.query(
      `UPDATE "rbac_policy" SET "version" = "version" + 1, "updated_at" = now() WHERE "id" = 1`,
    );
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `CREATE TABLE "role_permissions" ("role_id" uuid NOT NULL, "permission" character varying(64) NOT NULL, "action" character varying(64) NOT NULL, "granted_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), CONSTRAINT "pk_role_permissions" PRIMARY KEY ("role_id", "permission", "action"), CONSTRAINT "fk_role_permissions_role_id" FOREIGN KEY ("role_id") REFERENCES "roles"("id") ON DELETE CASCADE ON UPDATE NO ACTION)`,
    );
    await queryRunner.query(
      `INSERT INTO "role_permissions" ("role_id", "permission", "action") SELECT g."role_id", p."name", pa."action" FROM "role_grants" g JOIN "permissions" p ON p."id" = g."permission_id" JOIN "permission_actions" pa ON pa."permission_id" = g."permission_id" WHERE g."all_actions" OR EXISTS (SELECT 1 FROM "role_grant_actions" ga WHERE ga."grant_id" = g."id" AND ga."action" = pa."action")`,
    );
    await queryRunner.query(
      `CREATE FUNCTION "rbac_policy_bump_version"() RETURNS trigger AS $$ BEGIN UPDATE "rbac_policy" SET "version" = "version" + 1, "updated_at" = now() WHERE "id" = 1; RETURN NULL; END; $$ LANGUAGE plpgsql`,
    );
    await queryRunner.query(
      `CREATE TRIGGER "trg_role_permissions_bump_policy" AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON "role_permissions" FOR EACH STATEMENT EXECUTE FUNCTION "rbac_policy_bump_version"()`,
    );
    await queryRunner.query(
      `ALTER TABLE "user_roles" DROP CONSTRAINT "fk_user_roles_role_id"`,
    );
    await queryRunner.query(
      `ALTER TABLE "user_roles" ADD CONSTRAINT "fk_user_roles_role_id" FOREIGN KEY ("role_id") REFERENCES "roles"("id") ON DELETE CASCADE ON UPDATE NO ACTION`,
    );
    await queryRunner.query(
      `DROP INDEX "public"."idx_role_grant_actions_permission_action"`,
    );
    await queryRunner.query(`DROP TABLE "role_grant_actions"`);
    await queryRunner.query(
      `DROP INDEX "public"."idx_role_grants_permission_id"`,
    );
    await queryRunner.query(`DROP TABLE "role_grants"`);
    await queryRunner.query(`DROP TABLE "permission_actions"`);
    await queryRunner.query(
      `DROP INDEX "public"."idx_permissions_name_unique"`,
    );
    await queryRunner.query(`DROP TABLE "permissions"`);
    await queryRunner.query(`ALTER TABLE "roles" DROP COLUMN "updated_at"`);
    await queryRunner.query(`ALTER TABLE "roles" DROP COLUMN "description"`);
    await queryRunner.query(
      `UPDATE "rbac_policy" SET "version" = "version" + 1, "updated_at" = now() WHERE "id" = 1`,
    );
  }
}
