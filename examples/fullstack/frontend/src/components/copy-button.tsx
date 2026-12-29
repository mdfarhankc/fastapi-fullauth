import { Copy } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";

export function CopyButton({ text, label }: { text: string; label: string }) {
  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      toast.success("Copied");
    } catch {
      toast.error("Your browser blocked copying. Select the text instead.");
    }
  }
  return (
    <Button type="button" variant="outline" onClick={copy}>
      <Copy />
      {label}
    </Button>
  );
}
