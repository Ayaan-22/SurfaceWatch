import { NotificationsClient } from "@/components/notifications/notifications-client";

export default function NotificationsPage() {
  return (
    <>
      <div className="mb-6">
        <h1 className="text-3xl font-semibold text-white">Notifications</h1>
        <p className="mt-2 text-sm text-slate-400">Review scan updates and important findings.</p>
      </div>
      <NotificationsClient />
    </>
  );
}
