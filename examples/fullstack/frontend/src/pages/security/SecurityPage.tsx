import { PageHeader } from "@/components/page";

import { DeleteAccount, Password } from "./Account";
import { Passkeys } from "./Passkeys";
import { Providers } from "./Providers";
import { Sessions } from "./Sessions";
import { TwoFactor } from "./TwoFactor";

export function SecurityPage() {
  return (
    <>
      <PageHeader title="Security">How you sign in, and where you are signed in.</PageHeader>
      <TwoFactor />
      <Passkeys />
      <Providers />
      <Sessions />
      <Password />
      <DeleteAccount />
    </>
  );
}
