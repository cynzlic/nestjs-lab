import { MigrationInterface, QueryRunner } from 'typeorm';

export class LoginChallenges1797811200000 implements MigrationInterface {
  name = 'LoginChallenges1797811200000';

  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `CREATE TYPE "public"."login_challenges_method_enum" AS ENUM('otp', 'magic_link')`,
    );
    await queryRunner.query(
      `CREATE TYPE "public"."login_challenges_consumed_reason_enum" AS ENUM('confirmed', 'replaced', 'attempts_exhausted', 'user_inactive')`,
    );
    await queryRunner.query(
      `CREATE TABLE "login_challenges" ("id" uuid NOT NULL, "user_id" uuid NOT NULL, "method" "public"."login_challenges_method_enum" NOT NULL, "secret_hash" character varying(64) NOT NULL, "attempts" integer NOT NULL DEFAULT '0', "last_sent_at" TIMESTAMP WITH TIME ZONE NOT NULL, "consumed_at" TIMESTAMP WITH TIME ZONE, "consumed_reason" "public"."login_challenges_consumed_reason_enum", "created_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), CONSTRAINT "pk_login_challenges" PRIMARY KEY ("id"))`,
    );
    await queryRunner.query(
      `CREATE INDEX "idx_login_challenges_user_id" ON "login_challenges" ("user_id") `,
    );
    await queryRunner.query(
      `ALTER TABLE "login_challenges" ADD CONSTRAINT "fk_login_challenges_user_id" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE NO ACTION`,
    );
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `ALTER TABLE "login_challenges" DROP CONSTRAINT "fk_login_challenges_user_id"`,
    );
    await queryRunner.query(
      `DROP INDEX "public"."idx_login_challenges_user_id"`,
    );
    await queryRunner.query(`DROP TABLE "login_challenges"`);
    await queryRunner.query(
      `DROP TYPE "public"."login_challenges_consumed_reason_enum"`,
    );
    await queryRunner.query(
      `DROP TYPE "public"."login_challenges_method_enum"`,
    );
  }
}
