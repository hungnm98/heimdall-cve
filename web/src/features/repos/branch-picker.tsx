import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Check, GitBranch, Loader2, Search } from "lucide-react";
import * as React from "react";
import { repoBranchesQuery } from "@/api/queries";
import { errorMessage } from "@/api/problem";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";

function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = React.useState(value);
  React.useEffect(() => {
    const t = setTimeout(() => setV(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return v;
}

/**
 * Searchable branch list of a repo (live listing from the VCS host). The
 * typed text can be used as is, so a branch is still selectable when the
 * listing fails or the branch is not created yet.
 */
export function BranchPicker({
  id,
  owner,
  name,
  value,
  onChange,
  placeholder = "Search branches…",
}: {
  id: string;
  owner: string;
  name: string;
  value: string;
  onChange: (branch: string) => void;
  placeholder?: string;
}) {
  const [text, setText] = React.useState(value);
  const q = useDebounced(text.trim(), 250);
  const res = useQuery({ ...repoBranchesQuery(owner, name, q), placeholderData: keepPreviousData });
  const typed = text.trim();
  const listed = res.data?.items ?? [];
  const options = typed && !listed.includes(typed) ? [...listed, typed] : listed;
  const [active, setActive] = React.useState(0);
  const listRef = React.useRef<HTMLUListElement>(null);

  React.useEffect(() => setActive(0), [q]);
  React.useEffect(() => {
    listRef.current?.querySelector<HTMLElement>(`[data-index="${active}"]`)?.scrollIntoView({ block: "nearest" });
  }, [active]);

  const pick = (b: string) => {
    onChange(b);
    setText(b);
  };
  const onKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (!options.length) return;
      const step = e.key === "ArrowDown" ? 1 : -1;
      setActive((i) => (i + step + options.length) % options.length);
    } else if (e.key === "Enter" && options[active] !== undefined) {
      e.preventDefault(); // pick, don't submit the dialog form
      pick(options[active]);
    }
  };
  const listId = `${id}-list`;

  return (
    <div className="grid gap-2">
      <div className="relative">
        <Search aria-hidden className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
        <Input
          id={id}
          role="combobox"
          aria-expanded="true"
          aria-controls={listId}
          aria-autocomplete="list"
          aria-activedescendant={options.length ? `${id}-opt-${active}` : undefined}
          autoComplete="off"
          spellCheck={false}
          className="pl-8 pr-8"
          value={text}
          onChange={(e) => setText(e.target.value)}
          onKeyDown={onKeyDown}
          placeholder={placeholder}
        />
        {res.isFetching ? (
          <Loader2 aria-label="Loading branches" className="absolute right-2.5 top-1/2 size-4 -translate-y-1/2 animate-spin text-muted-foreground" />
        ) : null}
      </div>
      {res.isError ? (
        <p role="alert" className="text-xs text-destructive">
          Could not list branches: {errorMessage(res.error)}. You can still type a branch name.
        </p>
      ) : null}
      <ul
        ref={listRef}
        id={listId}
        role="listbox"
        aria-label="Branches"
        className="max-h-56 overflow-y-auto rounded-md border bg-background p-1 text-sm"
      >
        {options.length === 0 ? (
          <li className="px-2 py-1.5 text-muted-foreground">{res.isPending ? "Loading branches…" : "No branch matches."}</li>
        ) : (
          options.map((b, i) => {
            const selected = b === value;
            const custom = !listed.includes(b);
            return (
              <li
                key={b}
                id={`${id}-opt-${i}`}
                data-index={i}
                role="option"
                aria-selected={selected}
                className={cn(
                  "flex cursor-pointer items-center gap-2 rounded px-2 py-1.5",
                  i === active && "bg-accent text-accent-foreground",
                )}
                onMouseEnter={() => setActive(i)}
                onMouseDown={(e) => e.preventDefault()} // keep focus in the input
                onClick={() => pick(b)}
              >
                <GitBranch aria-hidden className="size-3.5 shrink-0 text-muted-foreground" />
                <span className="min-w-0 flex-1 truncate font-mono text-xs">{b}</span>
                {custom ? <span className="text-xs text-muted-foreground">use as typed</span> : null}
                {selected ? <Check aria-hidden className="size-4 shrink-0" /> : null}
              </li>
            );
          })
        )}
      </ul>
      {res.data && res.data.items.length >= 50 ? (
        <p className="text-xs text-muted-foreground">Showing the first 50 matches; type to narrow down.</p>
      ) : null}
    </div>
  );
}
