import { parse, serialize, type SerializeOptions } from 'cookie';

interface CookieListItem
  extends Pick<SerializeOptions, 'domain' | 'path' | 'sameSite' | 'secure'> {
  name: string;
  value: string;
}

type ResponseCookie = CookieListItem &
  Pick<SerializeOptions, 'httpOnly' | 'maxAge' | 'priority'>;

export type CookieWrite =
  | [name: string, value: string, options?: Partial<ResponseCookie>]
  | [options: ResponseCookie];

/**
 * Minimal cookie API shared by `next/headers` cookies and request/response
 * adapters used in route handlers and proxy.
 */
export interface CookieStore {
  get: (name: string) => { name: string; value: string } | undefined;
  getAll?: () => Array<{ name: string; value: string }>;
  set(...args: CookieWrite): void;
}

export type CookieProvider = () => CookieStore | Promise<CookieStore>;

/**
 * Cookie store adapter for Web `Request` and `Response` objects.
 */
export class HttpCookieStore implements CookieStore {
  private readonly mutations = new Map<string, string | undefined>();

  constructor(
    readonly req: Request,
    readonly res?: Response,
  ) {}

  get(cookieName: string): { name: string; value: string } | undefined {
    if (this.mutations.has(cookieName)) {
      const mutated = this.mutations.get(cookieName);
      return mutated === undefined
        ? undefined
        : { name: cookieName, value: mutated };
    }

    const value = parse(this.req.headers.get('cookie') ?? '')[cookieName];

    return value === undefined ? undefined : { name: cookieName, value };
  }

  getAll(): Array<{ name: string; value: string }> {
    const parsed = parse(this.req.headers.get('cookie') ?? '');
    const merged = new Map<string, string>();
    for (const [name, value] of Object.entries(parsed)) {
      if (value !== undefined) {
        merged.set(name, value);
      }
    }
    for (const [name, value] of this.mutations) {
      if (value === undefined) {
        merged.delete(name);
      } else {
        merged.set(name, value);
      }
    }
    return [...merged.entries()].map(([name, value]) => ({ name, value }));
  }

  set(name: string, value: string, cookie?: Partial<ResponseCookie>): void;
  set(options: ResponseCookie): void;
  set(
    nameOrOptions: string | ResponseCookie,
    value?: string,
    cookie?: Partial<ResponseCookie>,
  ) {
    if (typeof nameOrOptions === 'string') {
      return this.setCookie(nameOrOptions, value as string, cookie);
    }

    return this.setCookie(
      nameOrOptions.name,
      nameOrOptions.value,
      nameOrOptions,
    );
  }

  private setCookie(
    name: string,
    value: string,
    cookie?: Partial<ResponseCookie>,
  ) {
    if (!this.res) {
      return;
    }

    const cookieValue = serialize(name, value, cookie);

    this.res.headers.append('set-cookie', cookieValue);
    if (cookie?.maxAge === 0 || value === '') {
      this.mutations.set(name, undefined);
    } else {
      this.mutations.set(name, value);
    }
  }
}
