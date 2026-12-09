import { api, auth } from "../api.js";
import { h, toast, select, field, confirmModal, badge } from "../ui.js";

function templateEditor(t, onSaved) {
  const bg = h("div", { class: "modal-bg" });
  const close = () => bg.remove();
  bg.onclick = (e) => { if (e.target === bg) close(); };
  const title = h("input", { value: t?.title || "", placeholder: "Например: SQL-инъекция в параметре поиска" });
  const category = h("input", { value: t?.category || "", placeholder: "Веб, Сеть, Социальная инженерия" });
  const language = select([{ value: "ru", label: "Русский" }, { value: "en", label: "English" }], t?.language || "ru", () => {});
  const tags = h("input", { value: (t?.tags || []).join(", "), placeholder: "веб, sqli, вход" });
  const description = h("textarea", { value: t?.description || "", rows: 5, placeholder: "Что позволяет сделать уязвимость" });
  const recommendations = h("textarea", { value: t?.recommendations || "", rows: 4, placeholder: "Как устранить" });
  const cvss = h("input", { value: t?.cvss_vector || "", placeholder: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", style: { fontFamily: "monospace" } });
  const owasp = h("input", { value: t?.owasp || "", placeholder: "A03" });
  const wstg = h("input", { value: t?.wstg || "", placeholder: "WSTG-INPV-05" });
  const threats = h("input", { value: (t?.threat_codes || []).join(", "), placeholder: "УБИ.001, УБИ.002" });
  const fstec = {};
  for (const k of ["k", "l", "p", "e", "h"]) {
    fstec[k] = h("input", { value: t?.["fstec_" + k] || "", placeholder: k.toUpperCase() });
  }

  const err = h("div", { class: "err-text", style: { fontSize: "12px", marginBottom: "8px" } });
  const save = h("button", { class: "btn" }, "Сохранить");
  bg.append(h("div", { class: "modal", style: { width: "820px" } },
    h("div", { class: "between", style: { marginBottom: "14px" } },
      h("h3", { style: { margin: 0, fontSize: "17px" } }, t ? "Шаблон находки" : "Новый шаблон"),
      h("button", { class: "btn sec sm", onclick: close }, "Закрыть")),
    h("div", { class: "cols2" },
      field("Название", title),
      field("Категория", category),
      field("Язык", language),
      field("Теги (через запятую)", tags)),
    h("div", { class: "cols2" },
      field("CVSS-вектор", cvss),
      field("OWASP", owasp),
      field("WSTG", wstg),
      field("Коды угроз БДУ", threats)),
    h("div", { class: "cols3" },
      ...["k", "l", "p", "e", "h"].map(k => field("ФСТЭК " + k.toUpperCase(), fstec[k]))),
    field("Описание", description),
    field("Рекомендации", recommendations),
    err,
    h("div", { class: "row", style: { justifyContent: "flex-end" } }, save)));
  document.body.append(bg);

  save.onclick = async () => {
    const body = {
      title: title.value.trim(),
      category: category.value.trim(),
      language: language.value,
      tags: tags.value.split(",").map(x => x.trim()).filter(Boolean),
      description: description.value,
      recommendations: recommendations.value,
      cvss_vector: cvss.value.trim(),
      owasp: owasp.value.trim(),
      wstg: wstg.value.trim(),
      threat_codes: threats.value.split(",").map(x => x.trim()).filter(Boolean),
    };
    for (const k of Object.keys(fstec)) body["fstec_" + k] = fstec[k].value.trim();
    if (!body.title) { err.textContent = "Укажите название."; return; }
    save.disabled = true;
    try {
      if (t) await api.updateTemplate(t.id, body);
      else await api.createTemplate(body);
      toast(t ? "Шаблон обновлён" : "Шаблон создан");
      close();
      onSaved();
    } catch (e) { err.textContent = e.message; }
    finally { save.disabled = false; }
  };
}

function templateCard(t, onChanged) {
  const canEdit = auth.isAdmin || t.created_by === auth.user.id;
  const acts = h("div", { class: "row", style: { gap: "6px" } });
  if (canEdit) {
    acts.append(h("button", { class: "btn sec sm", onclick: () => templateEditor(t, onChanged) }, "Изменить"));
    acts.append(h("button", { class: "btn danger sm", onclick: () => confirmModal(`Удалить шаблон «${t.title}»?`, async () => {
      try { await api.deleteTemplate(t.id); toast("Шаблон удалён"); onChanged(); }
      catch (e) { toast(e.message, true); }
    }) }, "Удалить"));
  }
  const tags = (t.tags || []).slice(0, 6);
  return h("div", { class: "card pad template-card" },
    h("div", { class: "between", style: { alignItems: "flex-start" } },
      h("b", { style: { lineHeight: "1.3" } }, t.title),
      t.severity ? badge(t.severity) : null),
    h("div", { class: "muted", style: { fontSize: "12px", margin: "6px 0" } },
      [t.category, t.cvss_score != null ? "CVSS " + t.cvss_score : "", t.language].filter(Boolean).join(" · ")),
    t.description ? h("div", { class: "template-desc" }, t.description) : null,
    tags.length ? h("div", { class: "row", style: { gap: "6px", marginTop: "8px" } },
      ...tags.map(x => h("span", { class: "chip" }, x))) : null,
    acts.childNodes.length ? h("div", { style: { marginTop: "10px" } }, acts) : null);
}

export async function renderLibrary() {
  const box = h("div", {});
  let query = "";
  let tag = "";

  async function load() {
    try {
      const rows = await api.templates(query, tag);
      draw(rows);
    } catch (e) { toast(e.message, true); }
  }

  function draw(rows) {
    box.replaceChildren();
    const search = h("input", { value: query, placeholder: "Поиск по названию, описанию, категории", style: { maxWidth: "360px" },
      oninput: (e) => { query = e.target.value.trim(); clearTimeout(search._t); search._t = setTimeout(load, 300); } });
    const tagInput = h("input", { value: tag, placeholder: "Тег", style: { maxWidth: "180px" },
      onchange: (e) => { tag = e.target.value.trim(); load(); } });
    box.append(h("div", { class: "between", style: { marginBottom: "16px" } },
      h("h2", { style: { margin: 0 } }, "Библиотека находок"),
      h("button", { class: "btn", onclick: () => templateEditor(null, load) }, "Новый шаблон")));
    box.append(h("div", { class: "row", style: { marginBottom: "14px" } }, search, tagInput));
    if (!rows.length) {
      box.append(h("div", { class: "empty" }, query || tag
        ? "Ничего не найдено."
        : "Библиотека пуста. Сохраните находку из проекта или создайте шаблон."));
      return;
    }
    const grid = h("div", { class: "grid", style: { gridTemplateColumns: "repeat(auto-fill,minmax(300px,1fr))" } });
    for (const t of rows) grid.append(templateCard(t, load));
    box.append(grid);
  }

  await load();
  return box;
}

export async function openTemplatePicker(p, workType, onDone) {
  const bg = h("div", { class: "modal-bg" });
  const close = () => bg.remove();
  bg.onclick = (e) => { if (e.target === bg) close(); };
  const list = h("div", { class: "picker-list" });
  const search = h("input", { placeholder: "Поиск шаблона", style: { marginBottom: "10px" } });
  const modal = h("div", { class: "modal", style: { width: "760px" } },
    h("div", { class: "between", style: { marginBottom: "12px" } },
      h("h3", { style: { margin: 0, fontSize: "17px" } }, "Добавить из библиотеки"),
      h("button", { class: "btn sec sm", onclick: close }, "Закрыть")),
    search, list);
  bg.append(modal);
  document.body.append(bg);

  async function draw() {
    list.replaceChildren(h("div", { class: "empty" }, "Загрузка…"));
    try {
      const rows = await api.templates(search.value.trim());
      list.replaceChildren();
      if (!rows.length) { list.append(h("div", { class: "empty" }, "Шаблонов нет.")); return; }
      for (const t of rows) {
        list.append(h("div", { class: "picker-row" },
          h("div", { style: { flex: "1" } },
            h("b", {}, t.title),
            h("div", { class: "muted", style: { fontSize: "12px" } },
              [t.category, t.cvss_score != null ? "CVSS " + t.cvss_score : "", t.severity].filter(Boolean).join(" · ")),
            t.description ? h("div", { class: "template-desc", style: { marginTop: "4px" } }, t.description) : null),
          h("button", { class: "btn sm", onclick: async () => {
            try {
              const v = await api.addFromTemplate(p.id, t.id, workType);
              toast("Находка добавлена в проект");
              close();
              onDone && onDone(v);
            } catch (e) { toast(e.message, true); }
          } }, "Вставить")));
      }
    } catch (e) { list.replaceChildren(h("div", { class: "empty" }, e.message)); }
  }
  search.oninput = () => { clearTimeout(search._t); search._t = setTimeout(draw, 300); };
  await draw();
}
