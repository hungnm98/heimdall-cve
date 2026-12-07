import ReactMarkdown, { type Components } from "react-markdown";
import remarkGfm from "remark-gfm";
import { cn } from "@/lib/utils";

const PLUGINS = [remarkGfm];

const COMPONENTS: Components = {
  // Every link leaves the app: open it in a new tab without leaking the opener or referrer.
  a: ({ node: _node, ...props }) => <a {...props} target="_blank" rel="noreferrer noopener" />,
};

/** Compact styles for rendered Markdown (no typography plugin in this app). */
const STYLES = cn(
  "break-words text-sm [&>*+*]:mt-2",
  "[&_h1]:text-base [&_h1]:font-semibold [&_h2]:text-sm [&_h2]:font-semibold [&_h3]:text-sm [&_h3]:font-semibold [&_h4]:font-semibold",
  "[&_ul]:list-disc [&_ol]:list-decimal [&_ul]:pl-5 [&_ol]:pl-5 [&_li+li]:mt-0.5 [&_li>ul]:mt-0.5 [&_li>ol]:mt-0.5",
  "[&_a]:text-primary [&_a]:underline-offset-4 [&_a:hover]:underline",
  "[&_code]:rounded [&_code]:bg-muted [&_code]:px-1 [&_code]:py-0.5 [&_code]:font-mono [&_code]:text-xs",
  "[&_pre]:overflow-x-auto [&_pre]:rounded-md [&_pre]:bg-muted [&_pre]:p-2 [&_pre_code]:bg-transparent [&_pre_code]:p-0",
  "[&_blockquote]:border-l-2 [&_blockquote]:pl-3 [&_blockquote]:text-muted-foreground",
  "[&_table]:block [&_table]:overflow-x-auto [&_table]:text-xs [&_th]:border [&_th]:px-2 [&_th]:py-1 [&_th]:text-left [&_td]:border [&_td]:px-2 [&_td]:py-1",
  "[&_hr]:my-3",
);

/**
 * Renders untrusted Markdown (agent output). Raw HTML is never rendered (it shows
 * as text) and react-markdown's default URL sanitising drops javascript: and the like.
 */
export function Markdown({ children, className }: { children: string; className?: string }) {
  return (
    <div className={cn(STYLES, className)}>
      <ReactMarkdown remarkPlugins={PLUGINS} components={COMPONENTS}>
        {children}
      </ReactMarkdown>
    </div>
  );
}
