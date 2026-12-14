import { MigrationInterface, QueryRunner } from 'typeorm';

export class AuthIndexes1797897600000 implements MigrationInterface {
  name = 'AuthIndexes1797897600000';

  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `ALTER TABLE "users" ADD CONSTRAINT "chk_users_email_normalized" CHECK ("email" = lower(btrim("email")))`,
    );
    await queryRunner.query(
      `UPDATE "login_challenges" SET "consumed_at" = now(), "consumed_reason" = 'replaced' WHERE "consumed_at" IS NULL AND "id" NOT IN (SELECT DISTINCT ON ("user_id") "id" FROM "login_challenges" WHERE "consumed_at" IS NULL ORDER BY "user_id", "last_sent_at" DESC)`,
    );
    await queryRunner.query(
      `CREATE UNIQUE INDEX "uq_login_challenges_active_user_id" ON "login_challenges" ("user_id") WHERE "consumed_at" IS NULL`,
    );
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `DROP INDEX "public"."uq_login_challenges_active_user_id"`,
    );
    await queryRunner.query(
      `ALTER TABLE "users" DROP CONSTRAINT "chk_users_email_normalized"`,
    );
  }
}
