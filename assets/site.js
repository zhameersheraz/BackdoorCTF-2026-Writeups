(function () {
  "use strict";

  /* ---------------------------------------------------------- mobile menu */
  var bar = document.querySelector(".topbar-inner");
  var menuBtn = document.querySelector(".menu-btn");
  if (bar && menuBtn) {
    var closeMenu = function () {
      bar.classList.remove("is-open");
      menuBtn.setAttribute("aria-expanded", "false");
    };
    menuBtn.addEventListener("click", function () {
      var open = bar.classList.toggle("is-open");
      menuBtn.setAttribute("aria-expanded", open ? "true" : "false");
    });
    bar.querySelectorAll(".pillnav a").forEach(function (a) {
      a.addEventListener("click", closeMenu);
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape") closeMenu();
    });
  }

  /* -------------------------------------------------------- board filters */
  var board = document.getElementById("board-grid");
  if (board) {
    var state = { mode: "solved", cat: "all" };
    var modeBtns = Array.prototype.slice.call(document.querySelectorAll(".chip[data-mode]"));
    var catBtns = Array.prototype.slice.call(document.querySelectorAll(".chip[data-cat]"));
    var cats = Array.prototype.slice.call(board.querySelectorAll(".cat"));
    var countEl = document.getElementById("board-count");
    var emptyEl = document.getElementById("board-empty");

    var totals = cats.reduce(
      function (acc, c) {
        acc.solved += parseInt(c.dataset.solved, 10) || 0;
        acc.total += parseInt(c.dataset.total, 10) || 0;
        return acc;
      },
      { solved: 0, total: 0 }
    );

    var render = function () {
      board.dataset.mode = state.mode;
      board.dataset.cat = state.cat;

      modeBtns.forEach(function (b) {
        var on = b.dataset.mode === state.mode;
        b.classList.toggle("is-on", on);
        b.setAttribute("aria-pressed", on ? "true" : "false");
      });
      catBtns.forEach(function (b) {
        var on = b.dataset.cat === state.cat;
        b.classList.toggle("is-on", on);
        b.setAttribute("aria-pressed", on ? "true" : "false");
      });

      var visibleCats = 0;
      cats.forEach(function (c) {
        var matchesCat = state.cat === "all" || c.dataset.cat === state.cat;
        var solved = parseInt(c.dataset.solved, 10) || 0;
        var show = matchesCat && (state.mode === "all" || solved > 0);
        c.classList.toggle("is-hidden", !show);
        if (show) visibleCats++;
      });

      if (emptyEl) emptyEl.classList.toggle("is-on", visibleCats === 0);

      if (countEl) {
        if (state.cat === "all") {
          countEl.textContent =
            state.mode === "solved"
              ? totals.solved + " of " + totals.total + " collected"
              : totals.total + " challenges, " + totals.solved + " collected";
        } else {
          var cur = cats.filter(function (c) {
            return c.dataset.cat === state.cat;
          })[0];
          if (cur) {
            var name = cur.dataset.name || cur.dataset.cat;
            var cs = parseInt(cur.dataset.solved, 10) || 0;
            var ct = parseInt(cur.dataset.total, 10) || 0;
            countEl.textContent =
              state.mode === "solved"
                ? cs + " of " + ct + " in " + name
                : ct + " " + name + " challenges, " + cs + " collected";
          }
        }
      }
    };

    modeBtns.forEach(function (b) {
      b.addEventListener("click", function () {
        state.mode = b.dataset.mode;
        render();
      });
    });
    catBtns.forEach(function (b) {
      b.addEventListener("click", function () {
        state.cat = state.cat === b.dataset.cat ? "all" : b.dataset.cat;
        render();
      });
    });
    document.querySelectorAll("[data-show-all]").forEach(function (el) {
      el.addEventListener("click", function () {
        state.mode = "all";
        state.cat = "all";
        render();
      });
    });
    render();
  }

  /* ----------------------------------------------------------- copy buttons */
  var copyText = function (text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text).then(
        function () {
          return true;
        },
        function () {
          return legacyCopy(text);
        }
      );
    }
    return Promise.resolve(legacyCopy(text));
  };

  var legacyCopy = function (text) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.top = "-1000px";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    var ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (e) {
      ok = false;
    }
    document.body.removeChild(ta);
    return ok;
  };

  document.querySelectorAll("[data-copy]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var text = btn.getAttribute("data-copy");
      if (!text && btn.hasAttribute("data-copy-code")) {
        var pre = btn.closest(".code-block") && btn.closest(".code-block").querySelector("pre");
        text = pre ? pre.innerText : "";
      }
      text = text || "";
      copyText(text).then(function (ok) {
        if (!ok) return;
        var label = btn.querySelector(".copy-label");
        var old = label ? label.textContent : "";
        if (label) label.textContent = "Copied";
        btn.classList.add("is-done");
        window.setTimeout(function () {
          if (label) label.textContent = old;
          btn.classList.remove("is-done");
        }, 1600);
      });
    });
  });

  /* -------------------------------------------------------- toc scroll spy */
  var tocLinks = Array.prototype.slice.call(
    document.querySelectorAll(".toc a[href^='#'], .toc-mobile a[href^='#']")
  );
  if (tocLinks.length) {
    var heads = tocLinks
      .map(function (a) {
        return document.getElementById(a.getAttribute("href").slice(1));
      })
      .filter(Boolean);
    var activeId = "";
    var spy = function () {
      var current = heads[0] ? heads[0].id : "";
      for (var i = 0; i < heads.length; i++) {
        if (heads[i].getBoundingClientRect().top <= 140) current = heads[i].id;
      }
      if (current && current !== activeId) {
        activeId = current;
        tocLinks.forEach(function (a) {
          a.classList.toggle("is-active", a.getAttribute("href") === "#" + current);
        });
      }
    };
    var ticking = false;
    window.addEventListener(
      "scroll",
      function () {
        if (ticking) return;
        ticking = true;
        window.requestAnimationFrame(function () {
          spy();
          ticking = false;
        });
      },
      { passive: true }
    );
    spy();
  }

  /* --------------------------------------------------------------- lightbox */
  var lb = document.getElementById("lightbox");
  if (lb && typeof lb.showModal === "function") {
    var lbImg = lb.querySelector("img");
    document.querySelectorAll(".shot img").forEach(function (im) {
      im.tabIndex = 0;
      im.setAttribute("role", "button");
      im.setAttribute("aria-label", "Enlarge image: " + (im.alt || "screenshot"));
      var open = function () {
        lbImg.src = im.currentSrc || im.src;
        lbImg.alt = im.alt || "";
        lb.showModal();
      };
      im.addEventListener("click", open);
      im.addEventListener("keydown", function (e) {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          open();
        }
      });
    });
    lb.addEventListener("click", function (e) {
      if (e.target === lb || e.target.classList.contains("lightbox-inner") || e.target.closest(".lb-close")) {
        lb.close();
      }
    });
  }
})();
