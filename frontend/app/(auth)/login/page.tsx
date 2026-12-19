import type { Metadata } from "next";
import Link from "next/link";
import { LoginForm } from "@/components/auth/login-form";
import { AuthLayout } from "@/components/auth/auth-layout";

export const metadata: Metadata = {
  title: "Sign In",
  description: "Sign in to your SurfaceWatch workspace to review authorized asset monitoring and scan results.",
  robots: { index: false, follow: false }
};

export default function LoginPage() {
  return <AuthLayout title="Welcome back" description="Sign in to your SurfaceWatch workspace." footer={<>New to SurfaceWatch? <Link href="/register" className="font-semibold text-cyan-200 hover:underline">Create an account</Link></>}><LoginForm /></AuthLayout>;
}
