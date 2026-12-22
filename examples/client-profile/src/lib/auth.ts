import { createAuth } from '@go-mondo/auth-js/next';

type ExampleClaims = {
  roles?: string[];
  org_id?: string;
};

export const auth = createAuth<ExampleClaims>();
