import Link from "next/link";
import { LoginForm } from "@/components/auth/login-form";
import { AuthLayout } from "@/components/auth/auth-layout";

export default function LoginPage() {
  return <AuthLayout title="Welcome back" description="Sign in to your SurfaceWatch workspace." footer={<>New to SurfaceWatch? <Link href="/register" className="font-semibold text-cyan-200 hover:underline">Create an account</Link></>}><LoginForm /></AuthLayout>;
}
