import { MigrationInterface, QueryRunner } from 'typeorm';

export class RegistrationConfirmation1797552000000 implements MigrationInterface {
  name = 'RegistrationConfirmation1797552000000';

  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `ALTER TYPE "public"."verification_attempts_method_enum" RENAME VALUE 'code' TO 'otp'`,
    );
    await queryRunner.query(
      `ALTER TYPE "public"."verification_attempts_method_enum" RENAME VALUE 'link' TO 'magic_link'`,
    );
    await queryRunner.query(
      `ALTER TABLE "verification_attempts" ADD "last_sent_at" TIMESTAMP WITH TIME ZONE`,
    );
    await queryRunner.query(
      `CREATE INDEX "idx_verification_attempts_user_id" ON "verification_attempts" ("user_id") `,
    );
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `DROP INDEX "public"."idx_verification_attempts_user_id"`,
    );
    await queryRunner.query(
      `ALTER TABLE "verification_attempts" DROP COLUMN "last_sent_at"`,
    );
    await queryRunner.query(
      `ALTER TYPE "public"."verification_attempts_method_enum" RENAME VALUE 'magic_link' TO 'link'`,
    );
    await queryRunner.query(
      `ALTER TYPE "public"."verification_attempts_method_enum" RENAME VALUE 'otp' TO 'code'`,
    );
  }
}
