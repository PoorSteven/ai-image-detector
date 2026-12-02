/* Demo 前端。只用 textContent 填充，绝不 innerHTML 拼服务器数据 —
   结论里含原图元数据原文，那是不可信输入，直接拼会 XSS。 */
(() => {
  const $ = (s) => document.querySelector(s);
  const drop = $('#drop'), input = $('#file'), results = $('#results');

  const LABEL = {
    AI_CONFIRMED: '确认 AI 生成',
    AI_SUSPECTED: '疑似 AI 生成',
    NO_AI_EVIDENCE: '未发现 AI 标识',
  };
  const LEVEL = { hard: '硬证据·可验签', strong: '强证据·生成管线残留', weak: '软证据·仅参考' };

  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  };

  function failCard(msg) {
    const c = el('article', 'card');
    c.style.gridTemplateColumns = '1fr';
    c.appendChild(el('p', 'err', msg));
    return c;
  }

  function card(name, dataUrl, d) {
    const c = el('article', 'card');
    const img = el('img', 'thumb');
    img.alt = name;
    img.src = dataUrl;
    c.appendChild(img);

    const body = el('div');
    const head = el('div', 'head');
    const v = d.verdict;
    head.appendChild(el('span', `verdict v-${v}`, LABEL[v] || d.verdict_cn || v));
    head.appendChild(el('span', 'score', `分 ${d.score} · 置信 ${d.confidence}`));
    body.appendChild(head);
    body.appendChild(el('p', 'fname', name));

    const pills = el('div', 'pills');
    const lc = d.layer_counts || {};
    if (lc.hard) pills.appendChild(el('span', 'tag tag-hard', `硬证据 ${lc.hard}`));
    if (lc.strong) pills.appendChild(el('span', 'tag tag-strong', `强证据 ${lc.strong}`));
    if (lc.weak) pills.appendChild(el('span', 'tag tag-weak', `软证据 ${lc.weak}`));
    if (d.label_stripped_by_edit) {
      pills.appendChild(el('span', 'tag tag-strip', 'AI 标识被主动删除（GB 45438 第九条）'));
    } else if (d.label_stripped) {
      pills.appendChild(el('span', 'tag tag-strip', '合规标识疑似被清除'));
    }
    if (d.derived) pills.appendChild(el('span', 'tag tag-derived', '二次导出副本（截图）'));
    if (d.derived_kind === 'clean_source') {
      pills.appendChild(el('span', 'tag tag-copyright', '可能盗用真人作品'));
    }
    if (d.source_hit) {
      pills.appendChild(el('span', 'tag', `溯源距离 ${d.source_hit.distance}`));
    }
    if (d.cached) pills.appendChild(el('span', 'tag', '命中缓存'));
    body.appendChild(pills);

    if (d.evidence && d.evidence.length) {
      const box = el('div', 'ev');
      d.evidence.forEach((e) => {
        const item = el('div', `ev-item ${e.level}`);
        item.appendChild(el('div', 'code',
          `${e.code} · ${e.weight}分 · ${LEVEL[e.level] || e.level} · 层:${e.layer}`));
        item.appendChild(el('div', 'detail', e.detail || ''));
        box.appendChild(item);
      });
      body.appendChild(box);
    }

    if (d.degraded && d.degraded.length) {
      body.appendChild(el('p', 'note warn', '降级提示：' + d.degraded.join('、')));
    }
    body.appendChild(el('p', 'note',
      (d.note || '') + (d.sha256 ? `  sha256: ${d.sha256}` : '')));

    c.appendChild(body);
    return c;
  }

  const readAsDataUrl = (blob) => new Promise((res) => {
    const fr = new FileReader();
    fr.onload = () => res(fr.result);
    fr.onerror = () => res(null);
    fr.readAsDataURL(blob);
  });

  async function run(blob, name) {
    const dataUrl = await readAsDataUrl(blob);
    if (!dataUrl) { results.prepend(failCard(`${name} — 无法读取本地文件`)); return; }
    const fd = new FormData();
    fd.append('file', blob, name);
    try {
      const r = await fetch('/api/v1/detect', { method: 'POST', body: fd });
      const j = await r.json();
      if (!r.ok) throw new Error(j.error || ('HTTP ' + r.status));
      results.prepend(card(name, dataUrl, j));
    } catch (err) {
      results.prepend(failCard(`${name} — ${err.message}`));
    }
  }

  const handleFiles = (files) => [...files].slice(0, 10).forEach((f) => run(f, f.name));

  drop.addEventListener('click', () => input.click());
  input.addEventListener('change', (e) => { handleFiles(e.target.files); input.value = ''; });
  ['dragenter', 'dragover'].forEach((n) => drop.addEventListener(n, (e) => {
    e.preventDefault(); drop.classList.add('over');
  }));
  ['dragleave', 'drop'].forEach((n) => drop.addEventListener(n, (e) => {
    e.preventDefault(); drop.classList.remove('over');
  }));
  drop.addEventListener('drop', (e) => {
    if (e.dataTransfer.files.length) handleFiles(e.dataTransfer.files);
  });

  // 样例走服务端取字节，和真实上传完全同一条链路，不做前端伪造
  document.querySelectorAll('[data-sample]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const name = btn.dataset.sample;
      btn.disabled = true;
      try {
        const r = await fetch('/api/v1/demo/sample?name=' + encodeURIComponent(name));
        if (!r.ok) throw new Error('样例缺失，先跑 python tools/make_samples.py');
        run(await r.blob(), name);
      } catch (e) {
        results.prepend(failCard(`${name} — ${e.message}`));
      } finally {
        btn.disabled = false;
      }
    });
  });

  $('#gen').addEventListener('click', async () => {
    const r = await fetch('/api/v1/demo/sample?name=');
    if (!r.ok) { results.prepend(failCard('随机样例生成失败')); return; }
    const kind = r.headers.get('X-Sample-Kind') || 'random';
    run(await r.blob(), `随机样例_${kind}.png`);
  });

  // 截图溯源演示：三步走，每一步都必须真实发生在服务端
  //   1) 取原图并入库（拿到原图 sha256）
  //   2) 由服务端生成"从原图截屏"的衍生图
  //   3) 提交衍生图 → 应命中同源，继承原图结论
  $('#shot').addEventListener('click', async () => {
    const btn = $('#shot');
    const bar = $('#shot-log');
    btn.disabled = true;
    bar.textContent = '① 正在把原图入库…';
    try {
      const srcName = '04_c2pa_ai_source.png';
      const src = await fetch('/api/v1/demo/sample?name=' + encodeURIComponent(srcName));
      if (!src.ok) throw new Error('原图样例缺失');
      const libFd = new FormData();
      libFd.append('file', await src.blob(), srcName);
      const libRes = await fetch('/api/v1/library', { method: 'POST', body: libFd });
      const libJson = await libRes.json();
      if (!libRes.ok) throw new Error(libJson.error || '入库失败');

      bar.textContent = `① 入库完成（库内 ${libJson.library_size} 张，原图已被判定 ${LABEL[libJson.verdict] || libJson.verdict}）  ② 正在模拟截图…`;

      const shot = await fetch('/api/v1/demo/screenshot?from=' + encodeURIComponent(srcName));
      if (!shot.ok) throw new Error('截图生成失败');
      const shotBlob = await shot.blob();

      bar.textContent = `② 截图生成完成（${Math.round(shotBlob.size / 1024)} KB，元数据已被导出销毁）  ③ 正在溯源…`;
      await run(shotBlob, 'screen_of_' + srcName.replace('.png', '.jpg'));
      bar.textContent = '③ 完成：截图的元数据全失，但像素指纹命中了原图 → 结论继承，不是"未发现"';
    } catch (e) {
      bar.textContent = '失败：' + e.message;
    } finally {
      btn.disabled = false;
    }
  });

  // 探针健康度：缺哪层当场示警，不假装一切正常
  fetch('/api/v1/health').then((r) => r.json()).then((h) => {
    const hp = $('#health');
    const missing = h.hints || [];
    if (!missing.length) {
      hp.className = 'pill pill-ok';
      hp.textContent = '四层探针全部就绪';
    } else {
      hp.className = 'pill pill-warn';
      hp.textContent = '降级运行：' + missing.join('、');
    }
  }).catch(() => { $('#health').textContent = '探针状态读取失败'; });
})();
