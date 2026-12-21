import { Injectable } from '@nestjs/common';
import { Readable } from 'stream';

export class PhotoStreamFailedError extends Error {
  constructor() {
    super('photo stream failed');
    this.name = new.target.name;
  }
}

function toBuffer(chunk: unknown): Buffer | null {
  if (Buffer.isBuffer(chunk)) {
    return chunk;
  }
  if (chunk instanceof Uint8Array || typeof chunk === 'string') {
    return Buffer.from(chunk);
  }
  return null;
}

async function* remainderOf(
  iterator: AsyncIterator<unknown>,
  first: Buffer,
  maxBytes: number,
): AsyncGenerator<Buffer> {
  let total = first.length;
  let completed = false;
  try {
    yield first;
    for (;;) {
      const next = await iterator.next();
      if (next.done === true) {
        completed = true;
        return;
      }
      const chunk = toBuffer(next.value);
      if (chunk === null) {
        throw new PhotoStreamFailedError();
      }
      total += chunk.length;
      if (total > maxBytes) {
        throw new PhotoStreamFailedError();
      }
      yield chunk;
    }
  } catch {
    throw new PhotoStreamFailedError();
  } finally {
    if (!completed) {
      await iterator.return?.().catch(() => undefined);
    }
  }
}

@Injectable()
export class PhotoStreamService {
  async prime(
    body: Readable | Buffer,
    maxBytes: number,
    onStreamError: () => void,
  ): Promise<Readable | Buffer | null> {
    if (Buffer.isBuffer(body)) {
      return body.length > 0 && body.length <= maxBytes ? body : null;
    }
    const iterator = body[Symbol.asyncIterator]() as AsyncIterator<unknown>;
    const first = await this.firstChunk(iterator);
    if (first === null || first.length === 0 || first.length > maxBytes) {
      body.destroy();
      return null;
    }
    const stream = Readable.from(remainderOf(iterator, first, maxBytes), {
      objectMode: false,
    });
    stream.once('error', onStreamError);
    stream.once('close', () => {
      if (!body.readableEnded) {
        body.destroy();
      }
    });
    return stream;
  }

  private async firstChunk(
    iterator: AsyncIterator<unknown>,
  ): Promise<Buffer | null> {
    try {
      const first = await iterator.next();
      return first.done === true ? null : toBuffer(first.value);
    } catch {
      return null;
    }
  }
}
