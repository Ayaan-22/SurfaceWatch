import Link from "next/link";
import { RegisterForm } from "@/components/auth/register-form";
import { AuthLayout } from "@/components/auth/auth-layout";

export default function RegisterPage() {
  return <AuthLayout title="Create your account" description="Start monitoring the public assets you own or have explicit authorization to assess." footer={<>Already registered? <Link href="/login" className="font-semibold text-cyan-200 hover:underline">Sign in</Link></>}><RegisterForm /></AuthLayout>;
}
