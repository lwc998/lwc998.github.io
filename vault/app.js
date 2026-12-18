(() => {
  'use strict'

  const KEY_STORAGE = 'vault-session-key'

  const els = {
    gate: document.getElementById('gate'),
    desc: document.getElementById('gate-desc'),
    form: document.getElementById('gate-form'),
    input: document.getElementById('password'),
    btn: document.getElementById('unlock-btn'),
    error: document.getElementById('gate-error'),
    main: document.getElementById('main'),
    view: document.getElementById('view'),
    lockBtn: document.getElementById('lock-btn'),
  }

  let manifest = null
  let keyBytes = null
  let notes = []

  /* ---------- 编解码 ---------- */
  function b64ToBytes(b64) {
    const bin = atob(b64)
    const out = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
    return out
  }

  function bytesToB64(bytes) {
    let s = ''
    const chunk = 0x8000
    for (let i = 0; i < bytes.length; i += chunk) {
      s += String.fromCharCode(...bytes.subarray(i, i + chunk))
    }
    return btoa(s)
  }

  function readStoredKey() {
    try {
      const raw = sessionStorage.getItem(KEY_STORAGE)
      return raw ? b64ToBytes(raw) : null
    } catch {
      return null
    }
  }

  function storeKey(bytes) {
    try {
      sessionStorage.setItem(KEY_STORAGE, bytesToB64(bytes))
    } catch {
      // 隐私模式下可能不可用，忽略即可
    }
  }

  function clearStoredKey() {
    try {
      sessionStorage.removeItem(KEY_STORAGE)
    } catch {
      // ignore
    }
  }

  /* ---------- 解密 ---------- */
  async function deriveKeyBits(password, saltB64, iterations) {
    const enc = new TextEncoder()
    const baseKey = await crypto.subtle.importKey(
      'raw',
      enc.encode(password),
      'PBKDF2',
      false,
      ['deriveBits']
    )
    const bits = await crypto.subtle.deriveBits(
      {
        name: 'PBKDF2',
        salt: b64ToBytes(saltB64),
        iterations,
        hash: 'SHA-256',
      },
      baseKey,
      256
    )
    return new Uint8Array(bits)
  }

  async function decryptAll(rawKeyBytes, mf) {
    const key = await crypto.subtle.importKey(
      'raw',
      rawKeyBytes,
      { name: 'AES-GCM' },
      false,
      ['decrypt']
    )
    const decoder = new TextDecoder()
    const items = await Promise.all(
      mf.notes.map(async ({ id, file }) => {
        const res = await fetch('./data/' + file, { cache: 'no-store' })
        if (!res.ok) throw new Error('数据文件缺失: ' + file)
        const box = await res.json()
        const plain = await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: b64ToBytes(box.iv) },
          key,
          b64ToBytes(box.ct)
        )
        const data = JSON.parse(decoder.decode(plain))
        return { id, title: data.title, html: data.html, order: data.order, updatedAt: data.updatedAt }
      })
    )
    items.sort((a, b) => {
      const ao = a.order == null ? Number.MAX_SAFE_INTEGER : a.order
      const bo = b.order == null ? Number.MAX_SAFE_INTEGER : b.order
      return ao - bo || String(a.title).localeCompare(String(b.title), 'zh-Hans-CN')
    })
    return items
  }

  /* ---------- 界面状态 ---------- */
  function showError(msg) {
    els.error.textContent = msg || ''
    els.error.hidden = !msg
  }

  function setBusy(busy) {
    els.input.disabled = busy
    els.btn.disabled = busy
    els.btn.textContent = busy ? '解锁中…' : '解锁'
  }

  function showGate() {
    els.main.hidden = true
    els.gate.hidden = false
    els.form.hidden = false
    setBusy(false)
    showError('')
    els.desc.textContent = '输入访问密码后查看内容'
  }

  function showMain() {
    els.gate.hidden = true
    els.main.hidden = false
  }

  function currentId() {
    const raw = location.hash.replace(/^#\/?/, '')
    if (!raw) return ''
    try {
      return decodeURIComponent(raw)
    } catch {
      return raw
    }
  }

  function renderNotFound() {
    document.title = '私人笔记'
    els.view.innerHTML = ''
    const back = document.createElement('a')
    back.className = 'back-link'
    back.href = '#/'
    back.textContent = '← 返回目录'
    const box = document.createElement('div')
    box.className = 'empty'
    box.textContent = '没有找到这篇笔记，可能是链接有误或内容已更新。'
    els.view.append(back, box)
  }

  function renderList() {
    document.title = '私人笔记'
    els.view.innerHTML = ''

    const h = document.createElement('h1')
    h.className = 'list-title'
    h.textContent = '私人笔记'
    const sub = document.createElement('p')
    sub.className = 'list-sub'
    sub.textContent = `共 ${notes.length} 篇 · 关闭标签页后需重新输入密码`
    els.view.append(h, sub)

    if (notes.length === 0) {
      const empty = document.createElement('div')
      empty.className = 'empty'
      empty.textContent = '还没有笔记。'
      els.view.append(empty)
      return
    }

    const ul = document.createElement('ul')
    ul.className = 'note-list'
    for (const note of notes) {
      const li = document.createElement('li')
      const a = document.createElement('a')
      a.href = '#/' + encodeURIComponent(note.id)
      const title = document.createElement('span')
      title.className = 'item-title'
      title.textContent = note.title
      const meta = document.createElement('span')
      meta.className = 'item-meta'
      meta.textContent = note.updatedAt || ''
      a.append(title, meta)
      li.append(a)
      ul.append(li)
    }
    els.view.append(ul)
    window.scrollTo(0, 0)
  }

  function renderNote(note) {
    document.title = note.title + ' · 私人笔记'
    els.view.innerHTML = ''

    const back = document.createElement('a')
    back.className = 'back-link'
    back.href = '#/'
    back.textContent = '← 返回目录'

    const article = document.createElement('article')
    article.className = 'note'

    const title = document.createElement('h1')
    title.className = 'note-title'
    title.textContent = note.title

    const meta = document.createElement('p')
    meta.className = 'note-meta'
    meta.textContent = note.updatedAt ? `更新于 ${note.updatedAt}` : ''

    const body = document.createElement('div')
    body.className = 'note-body'
    // 内容来自自己的加密笔记，已在上游渲染为受信任的 HTML
    body.innerHTML = note.html || ''

    article.append(title, meta, body)
    els.view.append(back, article)
    window.scrollTo(0, 0)
  }

  function renderRoute() {
    if (!keyBytes) return
    const id = currentId()
    if (!id) return renderList()
    const note = notes.find((n) => n.id === id)
    if (!note) return renderNotFound()
    renderNote(note)
  }

  /* ---------- 解锁流程 ---------- */
  async function unlock(password) {
    const bits = await deriveKeyBits(password, manifest.salt, manifest.iterations)
    const items = await decryptAll(bits, manifest)
    keyBytes = bits
    notes = items
    storeKey(bits)
  }

  async function boot() {
    els.gate.hidden = false
    els.desc.textContent = '正在加载…'
    showError('')
    setBusy(true)

    try {
      const res = await fetch('./data/manifest.json', { cache: 'no-store' })
      if (!res.ok) throw new Error('manifest not found')
      manifest = await res.json()
    } catch {
      els.form.hidden = true
      els.desc.textContent = '还没有发布笔记'
      const tip = els.gate.querySelector('.gate-tip')
      if (tip) tip.hidden = true
      return
    }

    if (!manifest.notes || manifest.notes.length === 0) {
      els.form.hidden = true
      els.desc.textContent = '还没有发布笔记'
      return
    }

    els.form.hidden = false
    setBusy(false)
    els.desc.textContent = '输入访问密码后查看内容'

    const stored = readStoredKey()
    if (stored) {
      els.desc.textContent = '正在恢复解锁状态…'
      setBusy(true)
      try {
        const items = await decryptAll(stored, manifest)
        keyBytes = stored
        notes = items
        showMain()
        renderRoute()
        return
      } catch {
        clearStoredKey()
      }
      setBusy(false)
      els.desc.textContent = '输入访问密码后查看内容'
    }

    if (!els.gate.hidden) els.input.focus()
  }

  els.form.addEventListener('submit', async (e) => {
    e.preventDefault()
    if (!manifest || !els.input.value) return
    showError('')
    setBusy(true)
    try {
      await unlock(els.input.value)
      els.input.value = ''
      showMain()
      renderRoute()
    } catch {
      showError('密码错误，请重试')
      els.input.select()
    } finally {
      setBusy(false)
    }
  })

  els.lockBtn.addEventListener('click', () => {
    keyBytes = null
    notes = []
    clearStoredKey()
    document.title = '私人笔记'
    els.view.innerHTML = ''
    if (location.hash) {
      history.replaceState(null, '', location.pathname + location.search)
    }
    showGate()
    els.input.focus()
  })

  window.addEventListener('hashchange', renderRoute)

  boot()
})()
