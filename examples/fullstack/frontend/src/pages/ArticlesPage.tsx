import { Newspaper, Plus } from "lucide-react";
import { useId, useState, type ReactNode } from "react";
import { toast } from "sonner";

import { Form, Notice, TextField } from "@/components/form";
import { PageHeader } from "@/components/page";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import {
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty";
import { Field, FieldLabel } from "@/components/ui/field";
import { useAction, useData } from "@/hooks/data";
import { when } from "@/lib/format";

import { api } from "../api/auth";
import type { Article } from "../api/types";

export function ArticlesPage() {
  const articles = useData(api.articles);
  // Only decides which buttons to show. The API checks every request itself.
  const permissions = useData(api.articlePermissions);
  const can = (action: string) => permissions.data?.includes(`articles:${action}`) ?? false;
  const problem = articles.error ?? permissions.error;

  return (
    <>
      <div className="flex flex-wrap items-start justify-between gap-x-4">
        <PageHeader title="Articles">News and updates from the team.</PageHeader>
        {can("write") && (
          <ArticleEditor onSaved={articles.reload}>
            <Button className="mb-8 h-10 px-4">
              <Plus />
              New article
            </Button>
          </ArticleEditor>
        )}
      </div>
      {problem && <Notice kind="error">{problem}</Notice>}
      {articles.data?.length === 0 && (
        <Empty className="border border-dashed">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <Newspaper />
            </EmptyMedia>
            <EmptyTitle>No articles yet</EmptyTitle>
            <EmptyDescription>
              {can("write") ? "Write the first one." : "Check back later."}
            </EmptyDescription>
          </EmptyHeader>
        </Empty>
      )}
      <ul className="space-y-4">
        {articles.data?.map((article) => (
          <li key={article.id}>
            <ArticleCard
              article={article}
              canPublish={can("publish")}
              canDelete={can("delete")}
              onChange={articles.reload}
            />
          </li>
        ))}
      </ul>
    </>
  );
}

interface ArticleCardProps {
  article: Article;
  canPublish: boolean;
  canDelete: boolean;
  onChange: () => Promise<void>;
}

function ArticleCard({ article, canPublish, canDelete, onChange }: ArticleCardProps) {
  const action = useAction();
  const { id, title, published } = article;

  async function togglePublished() {
    await api.publishArticle(id, !published);
    await onChange();
    toast.success(published ? "Article unpublished" : "Article published");
  }

  return (
    <Card className="[--card-spacing:--spacing(5)]">
      <CardContent className="space-y-3">
        <div className="space-y-1">
          <h2 className="flex flex-wrap items-center gap-2 font-heading text-lg font-semibold wrap-anywhere">
            {title}
            {!published && <Badge variant="outline">Draft</Badge>}
          </h2>
          <p className="text-muted-foreground">
            {article.author}, {when(article.created_at)}
          </p>
        </div>
        <p className="max-w-[70ch] text-base wrap-anywhere whitespace-pre-line">{article.body}</p>
        {action.error && <Notice kind="error">{action.error}</Notice>}
        {(article.can_edit || canPublish || canDelete) && (
          <div className="flex gap-2 pt-1">
            {canPublish && (
              <Button
                type="button"
                variant={published ? "outline" : "default"}
                disabled={action.busy}
                onClick={() => action.run(togglePublished)}
              >
                {published ? "Unpublish" : "Publish"}
              </Button>
            )}
            {article.can_edit && (
              <ArticleEditor article={article} onSaved={onChange}>
                <Button type="button" variant="outline">
                  Edit
                </Button>
              </ArticleEditor>
            )}
            {canDelete && <DeleteArticle article={article} onDeleted={onChange} />}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

interface ArticleEditorProps {
  /** Leave out to write a new one. */
  article?: Article;
  onSaved: () => Promise<void>;
  /** The button that opens the editor. */
  children: ReactNode;
}

function ArticleEditor({ article, onSaved, children }: ArticleEditorProps) {
  const [open, setOpen] = useState(false);
  const action = useAction();
  const id = useId();

  async function save(title = "", body = "") {
    if (article) await api.editArticle(article.id, title, body);
    else await api.writeArticle(title, body);
    setOpen(false);
    await onSaved();
    toast.success(article ? "Changes saved" : "Draft saved");
  }

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>{children}</DialogTrigger>
      <DialogContent className="gap-5 p-6 sm:max-w-lg">
        <DialogHeader>
          <DialogTitle className="text-xl font-semibold">
            {article ? "Edit article" : "New article"}
          </DialogTitle>
          <DialogDescription>
            {article?.published
              ? "Readers see your changes as soon as you save."
              : "It stays a draft until someone publishes it."}
          </DialogDescription>
        </DialogHeader>
        <Form
          action={action}
          submit={article ? "Save changes" : "Save draft"}
          onSubmit={(v) => save(v.title, v.body)}
        >
          <TextField
            label="Title"
            name="title"
            defaultValue={article?.title}
            maxLength={200}
            autoFocus
            required
          />
          <Field>
            <FieldLabel htmlFor={id}>Text</FieldLabel>
            <textarea
              id={id}
              name="body"
              defaultValue={article?.body}
              rows={6}
              maxLength={5000}
              required
              className="w-full rounded-lg border border-input bg-card px-2.5 py-2 text-base outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 md:text-sm dark:bg-input/30"
            />
          </Field>
        </Form>
      </DialogContent>
    </Dialog>
  );
}

function DeleteArticle({ article, onDeleted }: { article: Article; onDeleted: () => Promise<void> }) {
  const [open, setOpen] = useState(false);
  const action = useAction();

  async function remove() {
    await api.deleteArticle(article.id);
    setOpen(false);
    await onDeleted();
    toast.success("Article deleted");
  }

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button type="button" variant="destructive">
          Delete
        </Button>
      </DialogTrigger>
      <DialogContent className="gap-5 p-6">
        <DialogHeader>
          <DialogTitle className="text-xl font-semibold">Delete this article?</DialogTitle>
          <DialogDescription>"{article.title}" will be gone for everyone.</DialogDescription>
        </DialogHeader>
        <Form action={action} submit="Delete article" variant="destructive" onSubmit={remove} />
      </DialogContent>
    </Dialog>
  );
}
