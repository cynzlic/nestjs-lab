import { MigrationInterface, QueryRunner } from 'typeorm';

export class Migration1796823818759 implements MigrationInterface {
  name = 'Migration1796823818759';

  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `CREATE TYPE "public"."users_status_enum" AS ENUM('active', 'pending')`,
    );
    await queryRunner.query(
      `CREATE TABLE "users" ("id" uuid NOT NULL DEFAULT uuid_generate_v4(), "email" character varying(320) NOT NULL, "password_hash" text NOT NULL, "status" "public"."users_status_enum" NOT NULL, "created_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), CONSTRAINT "PK_a3ffb1c0c8416b9fc6f907b7433" PRIMARY KEY ("id"))`,
    );
    await queryRunner.query(
      `CREATE UNIQUE INDEX "idx_users_email_unique" ON "users" ("email") `,
    );
    await queryRunner.query(
      `CREATE TYPE "public"."verification_attempts_method_enum" AS ENUM('code', 'link')`,
    );
    await queryRunner.query(
      `CREATE TABLE "verification_attempts" ("id" uuid NOT NULL DEFAULT uuid_generate_v4(), "user_id" uuid NOT NULL, "method" "public"."verification_attempts_method_enum" NOT NULL, "secret_hmac" character varying(64) NOT NULL, "failed_attempts" integer NOT NULL DEFAULT '0', "max_attempts" integer NOT NULL DEFAULT '5', "expires_at" TIMESTAMP WITH TIME ZONE NOT NULL, "consumed_at" TIMESTAMP WITH TIME ZONE, "created_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), CONSTRAINT "PK_2cc0cabfe71231719a23cfcdaf8" PRIMARY KEY ("id"))`,
    );
    await queryRunner.query(
      `CREATE INDEX "idx_verification_secret_hmac" ON "verification_attempts" ("secret_hmac") `,
    );
    await queryRunner.query(
      `ALTER TABLE "verification_attempts" ADD CONSTRAINT "FK_a976188aa79be6d9656b9c1636b" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE NO ACTION`,
    );
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `ALTER TABLE "verification_attempts" DROP CONSTRAINT "FK_a976188aa79be6d9656b9c1636b"`,
    );
    await queryRunner.query(
      `DROP INDEX "public"."idx_verification_secret_hmac"`,
    );
    await queryRunner.query(`DROP TABLE "verification_attempts"`);
    await queryRunner.query(
      `DROP TYPE "public"."verification_attempts_method_enum"`,
    );
    await queryRunner.query(`DROP INDEX "public"."idx_users_email_unique"`);
    await queryRunner.query(`DROP TABLE "users"`);
    await queryRunner.query(`DROP TYPE "public"."users_status_enum"`);
  }
}
