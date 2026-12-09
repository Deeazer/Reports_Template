import { api, auth } from "../api.js";
import { h, toast, select, field, confirmModal, fmtDate } from "../ui.js";

const STATUS = {
  draft: "Черновик",
  review: "На проверке",
  approved: "Утверждён",
  sent: "Отправлен",
};

function statusChip(s) {
  return h("span", { class: "chip snap-" + s.status }, STATUS[s.status] || s.status);
}

function modal(title, body, actions) {
  const bg = h("div", { class: "modal-bg" });
  const close = () => bg.remove();
  bg.onclick = (e) => { if (e.target === bg) close(); };
  bg.append(h("div", { class: "modal", style: { width: "720px" } },
    h("div", { class: "between", style: { marginBottom: "14px" } },
      h("h3", { style: { margin: 0, fontSize: "17px" } }, title),
      h("button", { class: "btn sec sm", onclick: close }, "Закрыть")),
    body,
    actions ? h("div", { class: "row", style: { justifyContent: "flex-end", marginTop: "16px" } }, ...actions) : null));
  document.body.append(bg);
  return { bg, close };
}

function checkList(checks, limit = 8) {
  if (!checks.length) return h("div", { class: "muted" }, "Замечаний нет.");
  const box = h("div", { class: "check-list" });
  for (const c of checks.slice(0, limit)) {
    box.append(h("div", { class: "check " + c.level },
      h("span", { class: "check-mark" }, c.level === "error" ? "Ошибка" : "Замечание"),
      h("span", {}, c.message)));
  }
  if (checks.length > limit) box.append(h("div", { class: "muted", style: { fontSize: "12px" } }, `Ещё ${checks.length - limit}`));
  return box;
}

export async function versionsTab(p, manage, onChanged) {
  const box = h("div", {});
  let rows = [];
  let ready = null;

  async function load() {
    try {
      const [list, r] = await Promise.all([api.snapshots(p.id), api.readiness(p.id)]);
      rows = list;
      ready = r;
      draw();
    } catch (e) { toast(e.message, true); }
  }

  function draw() {
    box.replaceChildren();
    const canReview = manage || p.reviewer_id === auth.user.id;

    // --- готовность ---
    const errors = (ready?.checks || []).filter(c => c.level === "error");
    const warnings = (ready?.checks || []).filter(c => c.level === "warning");
    const readyCard = h("div", { class: "card pad", style: { marginBottom: "16px" } },
      h("div", { class: "between", style: { marginBottom: "8px" } },
        h("b", {}, "Готовность отчёта"),
        h("span", { class: ready?.ready ? "ok-text" : "err-text" },
          ready?.ready ? "Ошибок нет" : `Ошибок: ${errors.length} · замечаний: ${warnings.length}`)),
      checkList([...errors, ...warnings]));
    box.append(readyCard);

    // --- ревьюер ---
    if (!p.is_archived) {
      const reviewerBox = h("div", { class: "card pad", style: { marginBottom: "16px" } });
      if (manage) {
        const sel = select([], p.reviewer_id, async (value) => {
          try {
            const updated = await api.updateProject(p.id, { reviewer_id: value ? Number(value) : null });
            p.reviewer_id = updated.reviewer_id;
            p.reviewer_name = updated.reviewer_name;
            toast("Ревьюер обновлён");
            draw();
          } catch (e) { toast(e.message, true); draw(); }
        }, { placeholder: "— не назначен —" });
        api.reviewers(p.id).then(users => {
          for (const u of users) sel.append(h("option", { value: u.id, selected: u.id === p.reviewer_id }, u.full_name));
        }).catch(() => {});
        reviewerBox.append(field("Ревьюер проекта", sel));
        reviewerBox.append(h("div", { class: "muted", style: { fontSize: "12px" } },
          "Ревьюер утверждает версии отчёта. Если он не назначен, утверждает администратор или создатель проекта."));
      } else {
        reviewerBox.append(h("div", {}, h("span", { class: "muted" }, "Ревьюер: "),
          p.reviewer_name || "не назначен"));
      }
      box.append(reviewerBox);
    }

    // --- версии ---
    const head = h("div", { class: "between", style: { marginBottom: "10px" } },
      h("b", {}, "Версии отчёта"),
      !p.is_archived && h("button", { class: "btn", onclick: openCreate }, "Зафиксировать версию"));
    box.append(head);

    if (!rows.length) {
      box.append(h("div", { class: "empty" }, "Версий пока нет. Зафиксируйте первую версию перед согласованием."));
      return;
    }

    const table = h("table", {},
      h("thead", {}, h("tr", {},
        h("th", {}, "Версия"), h("th", {}, "Статус"), h("th", {}, "Автор"),
        h("th", {}, "Когда"), h("th", {}, "Проверка"), h("th", {}, "Файл"), h("th", {}, ""))));
    const tbody = h("tbody", {});
    for (const s of rows) {
      const own = s.created_by === auth.user.id;
      const actions = h("div", { class: "row", style: { gap: "6px", flexWrap: "nowrap" } });
      if (s.has_report) {
        actions.append(h("button", {
          class: "btn sec sm", "data-lock-skip": "1",
          onclick: async () => {
            try { await api.downloadSnapshot(s.id, `Отчет_v${s.version}.docx`); }
            catch (e) { toast(e.message, true); }
          },
        }, "DOCX"));
      }
      if (s.has_pdf) {
        actions.append(h("button", {
          class: "btn sec sm", "data-lock-skip": "1",
          onclick: async () => {
            try { await api.downloadSnapshotPdf(s.id, `Отчет_v${s.version}.pdf`); }
            catch (e) { toast(e.message, true); }
          },
        }, "PDF"));
      }
      actions.append(h("button", { class: "btn sec sm", "data-lock-skip": "1", onclick: () => openDetail(s.id) }, "Открыть"));
      if (s.version > 1) actions.append(h("button", { class: "btn sec sm", "data-lock-skip": "1", onclick: () => openDiff(s) }, "Сравнить"));
      if (!p.is_archived && s.status === "draft" && (manage || own)) {
        actions.append(h("button", { class: "btn danger sm", onclick: () => confirmModal(`Удалить версию ${s.version}?`, async () => {
          try { await api.deleteSnapshot(s.id); toast("Версия удалена"); await load(); onChanged && onChanged(); }
          catch (e) { toast(e.message, true); }
        }) }, "Удалить"));
      }
      const check = s.checks_summary || {};
      tbody.append(h("tr", {},
        h("td", {}, h("b", {}, "v" + s.version)),
        h("td", {}, statusChip(s)),
        h("td", {}, s.created_by_name || "—"),
        h("td", {}, fmtDate(s.created_at) || "—"),
        h("td", {}, check.ready === false
          ? h("span", { class: "err-text" }, `ошибок ${check.errors ?? 0}, замечаний ${check.warnings ?? 0}`)
          : h("span", { class: "ok-text" }, "готова")),
        h("td", {}, s.has_report ? `${Math.max(1, Math.round((s.docx_size || 0) / 1024))} КБ` : "—"),
        h("td", {}, actions)));
    }
    table.append(tbody);
    box.append(h("div", { class: "card", style: { padding: "0", overflow: "hidden" } }, table));

    function openCreate() {
      const comment = h("textarea", { placeholder: "Что вошло в эту версию", rows: 3 });
      const info = h("div", { style: { marginBottom: "12px" } });
      const body = h("div", {},
        field("Комментарий к версии", comment),
        info);
      const submit = h("button", { class: "btn" }, "Зафиксировать");
      const m = modal("Новая версия отчёта", body, [submit]);
      submit.onclick = async () => {
        submit.disabled = true;
        try {
          const s = await api.createSnapshot(p.id, { comment: comment.value });
          toast(`Версия ${s.version} зафиксирована`);
          m.close();
          await load();
          onChanged && onChanged();
        } catch (e) { toast(e.message, true); }
        finally { submit.disabled = false; }
      };
      const errors = (ready?.checks || []).filter(c => c.level === "error");
      info.append(errors.length
        ? h("div", { class: "err-text", style: { fontSize: "12px" } },
            "Версия сохранится как черновик. Утвердить её не получится, пока не исправлены ошибки.")
        : h("div", { class: "muted", style: { fontSize: "12px" } },
            "DOCX, PDF и копии изображений сохраняются вместе с версией. Дальнейшие правки проекта её не изменят."));
    }

    async function openDetail(sid) {
      let s;
      try { s = await api.snapshot(sid); }
      catch (e) { toast(e.message, true); return; }
      const body = h("div", {},
        h("div", { class: "row", style: { marginBottom: "10px" } },
          statusChip(s), h("span", { class: "muted" }, `v${s.version} · ${s.created_by_name || "—"} · ${fmtDate(s.created_at)}`)),
        s.comment ? h("div", { style: { marginBottom: "10px" } }, h("span", { class: "muted" }, "Комментарий: "), s.comment) : null,
        s.review_comment ? h("div", { style: { marginBottom: "10px" } }, h("span", { class: "muted" }, "Проверка: "), s.review_comment) : null,
        h("div", { class: "sec-title", style: { marginTop: "12px" } }, "Проверка при фиксации"),
        checkList(s.checks?.checks || [], 20),
        s.has_report ? h("div", { class: "muted", style: { fontSize: "12px", marginTop: "12px" } },
          `DOCX ${Math.round((s.docx_size || 0) / 1024)} КБ · SHA-256 ${String(s.docx_sha256 || "").slice(0, 16)}…`) : null,
        s.has_pdf ? h("div", { class: "muted", style: { fontSize: "12px" } },
          `PDF ${Math.round((s.pdf_size || 0) / 1024)} КБ · SHA-256 ${String(s.pdf_sha256 || "").slice(0, 16)}…`) : null,
      );

      // комментарии к версии, разделу или находке
      const comments = s.comments || [];
      body.append(h("div", { class: "sec-title", style: { marginTop: "14px" } }, "Комментарии"));
      const commentList = h("div", {});
      if (!comments.length) {
        commentList.append(h("div", { class: "muted", style: { fontSize: "12px" } }, "Комментариев нет."));
      }
      for (const c of comments) {
        const meta = [c.author_name, fmtDate(c.created_at), c.target_title].filter(Boolean).join(" · ");
        const row = h("div", { class: "comment" },
          h("div", { class: "comment-meta" }, meta),
          h("div", {}, c.body));
        if (!p.is_archived && s.status !== "approved" && s.status !== "sent"
            && (c.author_id === auth.user.id || canReview)) {
          row.append(h("button", {
            class: "btn danger sm",
            onclick: () => confirmModal("Удалить комментарий?", async () => {
              try { await api.deleteSnapshotComment(s.id, c.id); dlg.close(); openDetail(sid); }
              catch (e) { toast(e.message, true); }
            }),
          }, "Удалить"));
        }
        commentList.append(row);
      }
      body.append(commentList);

      if (!p.is_archived && s.status !== "approved" && s.status !== "sent") {
        const targets = [
          { value: "project:", label: "Проект в целом" },
          { value: "section:Общие данные", label: "Раздел «Общие данные»" },
          { value: "section:1.6 Реквизиты сторон", label: "Раздел 1.6 «Реквизиты сторон»" },
          { value: "section:1.7 Состав исполнителей", label: "Раздел 1.7 «Состав исполнителей»" },
          { value: "section:Результаты тестирования", label: "Раздел «Результаты тестирования»" },
          ...(s.payload?.vulns || []).map(v => ({ value: `vuln:${v.id}`, label: `Находка: ${v.title}` })),
        ];
        const target = select(targets, "project:", () => {}, {});
        const text = h("textarea", { rows: 2, placeholder: "Что исправить или уточнить" });
        const add = h("button", { class: "btn sec sm" }, "Добавить");
        add.onclick = async () => {
          const [kind, ...rest] = target.value.split(":");
          const title = rest.join(":");
          if (!text.value.trim()) { toast("Комментарий пуст", true); return; }
          add.disabled = true;
          try {
            const data = { target_type: kind, body: text.value.trim() };
            if (kind === "vuln") data.target_id = Number(title);
            else data.target_title = title;
            await api.addSnapshotComment(s.id, data);
            dlg.close();
            openDetail(sid);
          } catch (e) { toast(e.message, true); }
          finally { add.disabled = false; }
        };
        body.append(h("div", { class: "comment-form" },
          field("К чему", target), text, h("div", { class: "row" }, add)));
      }

      const actions = [];
      if (s.has_report) actions.push(h("button", {
        class: "btn sec", "data-lock-skip": "1",
        onclick: () => api.downloadSnapshot(s.id, `Отчет_v${s.version}.docx`).catch(e => toast(e.message, true)),
      }, "Скачать DOCX"));
      if (s.has_pdf) actions.push(h("button", {
        class: "btn sec", "data-lock-skip": "1",
        onclick: () => api.downloadSnapshotPdf(s.id, `Отчет_v${s.version}.pdf`).catch(e => toast(e.message, true)),
      }, "Скачать PDF"));
      if (s.version > 1) actions.push(h("button", { class: "btn sec", onclick: () => { dlg.close(); openDiff(s); } }, "Сравнить с предыдущей"));

      if (!p.is_archived) {
        if (s.status === "draft") {
          actions.push(h("button", { class: "btn", onclick: () => transition(s.id, "review", "Версия отправлена на проверку", dlg) }, "На проверку"));
        }
        if (s.status === "review" && canReview) {
          const rc = h("textarea", { placeholder: "Комментарий проверки (необязательно)", rows: 2 });
          body.append(field("Комментарий проверки", rc));
          actions.push(h("button", {
            class: "btn sec",
            onclick: () => saveReview(s.id, rc.value, dlg),
          }, "Сохранить комментарий"));
          actions.push(h("button", { class: "btn sec", onclick: () => transition(s.id, "draft", "Версия возвращена в работу", dlg) }, "Вернуть в работу"));
          actions.push(h("button", { class: "btn", onclick: () => transition(s.id, "approved", "Версия утверждена", dlg) }, "Утвердить"));
        }
        if (s.status === "approved" && canReview) {
          actions.push(h("button", { class: "btn", onclick: () => transition(s.id, "sent", "Отметка об отправке сохранена", dlg) }, "Отметить отправленной"));
        }
      }
      const dlg = modal(`Версия ${s.version}`, body, actions);
    }

    async function transition(sid, status, message, dlg) {
      try {
        await api.updateSnapshot(sid, { status });
        toast(message);
        dlg.close();
        await load();
        onChanged && onChanged();
      } catch (e) { toast(e.message, true); }
    }

    async function saveReview(sid, text, dlg) {
      try { await api.updateSnapshot(sid, { review_comment: text }); toast("Комментарий сохранён"); dlg.close(); await load(); }
      catch (e) { toast(e.message, true); }
    }

    async function openDiff(s) {
      let d;
      try { d = await api.snapshotDiff(s.id); }
      catch (e) { toast(e.message, true); return; }
      const body = h("div", {});
      if (d.from == null) {
        body.append(h("div", { class: "muted" }, "Предыдущей версии нет."));
      } else {
        body.append(h("div", { class: "muted", style: { marginBottom: "10px" } }, `Версия ${d.from} → ${d.to}`));
        if (d.project.length) {
          body.append(h("div", { class: "sec-title", style: { marginTop: "0" } }, "Проект"));
          const t = h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Поле"), h("th", {}, "Было"), h("th", {}, "Стало"))));
          const tb = h("tbody", {});
          for (const x of d.project) {
            tb.append(h("tr", {}, h("td", {}, x.label),
              h("td", { class: "diff-cell" }, String(x.before || "—")),
              h("td", { class: "diff-cell" }, String(x.after || "—"))));
          }
          t.append(tb); body.append(t);
        }
        const f = d.findings;
        if (f.added.length || f.removed.length) {
          body.append(h("div", { class: "sec-title" }, "Находки"));
          for (const x of f.added) body.append(h("div", { class: "ok-text" }, `+ ${x.title}`));
          for (const x of f.removed) body.append(h("div", { class: "err-text" }, `− ${x.title}`));
        }
        if (f.changed.length) {
          body.append(h("div", { class: "sec-title" }, "Изменённые находки"));
          for (const x of f.changed) {
            body.append(h("div", { style: { marginBottom: "8px" } }, h("b", {}, x.title)));
            for (const c of x.fields) {
              body.append(h("div", { class: "diff-row" },
                h("span", { class: "muted" }, c.label + ": "),
                h("span", { class: "diff-cell" }, String(c.before || "—")),
                " → ",
                h("span", { class: "diff-cell" }, String(c.after || "—"))));
            }
          }
        }
        if (!d.project.length && !f.added.length && !f.removed.length && !f.changed.length) {
          body.append(h("div", { class: "muted" }, "Содержание версий совпадает."));
        }
      }
      modal(`Сравнение версий`, body);
    }
  }

  await load();
  return box;
}
