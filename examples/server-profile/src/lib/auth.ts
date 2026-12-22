import { createAuth } from '@go-mondo/auth-js';

type ExampleClaims = {
  roles?: string[];
  org_id?: string;
};

export const auth = createAuth<ExampleClaims>();
