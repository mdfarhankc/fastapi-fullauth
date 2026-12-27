import { Link, useNavigate } from "react-router";

import { Form, NewPasswordField, TextField } from "@/components/form";
import { AuthCard } from "@/components/page";
import { useAction } from "@/hooks/data";

import { api } from "../api/auth";
import { ApiError } from "../api/client";
import { useSession } from "../session/SessionContext";

export function RegisterPage() {
  const { setUser } = useSession();
  const navigate = useNavigate();
  const action = useAction();

  async function register(values: Record<string, string>) {
    const { email = "", new_password: password = "", display_name = "" } = values;
    await api.register({ email, password, display_name });
    // The answer is the same whether or not the address was taken, so a taken
    // one only shows up as a sign-in that fails.
    try {
      const result = await api.login(email, password);
      if ("user" in result) return setUser(result.user);
    } catch (error) {
      if (!(error instanceof ApiError && error.status === 401)) throw error;
    }
    await navigate("/login", {
      state: { notice: "If that address was free, your account is ready. Sign in to continue." },
    });
  }

  return (
    <AuthCard
      title="Create an account"
      description="We'll email you a link to confirm your address."
      footer={
        <>
          Already have one?{" "}
          <Link to="/login" className="font-medium text-primary underline underline-offset-4">
            Sign in
          </Link>
        </>
      }
    >
      <Form action={action} submit="Create account" wide onSubmit={register}>
        <TextField label="Name" name="display_name" autoComplete="name" maxLength={100} required />
        <TextField label="Email" name="email" type="email" autoComplete="username" required />
        <NewPasswordField />
      </Form>
    </AuthCard>
  );
}
