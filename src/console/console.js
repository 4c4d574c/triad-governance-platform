(function () {
    "use strict";

    function copyText(text) {
        if (navigator.clipboard && window.isSecureContext) {
            return navigator.clipboard.writeText(text);
        }
        return new Promise(function (resolve, reject) {
            try {
                var area = document.createElement("textarea");
                area.value = text;
                area.setAttribute("readonly", "");
                area.style.position = "fixed";
                area.style.opacity = "0";
                document.body.appendChild(area);
                area.select();
                var ok = document.execCommand("copy");
                document.body.removeChild(area);
                ok ? resolve() : reject(new Error("copy failed"));
            } catch (error) {
                reject(error);
            }
        });
    }

    document.addEventListener("click", function (event) {
        var copyButton = event.target.closest("[data-copy]");
        if (copyButton) {
            event.preventDefault();
            var target = copyButton.getAttribute("data-copy");
            var value = "";
            if (copyButton.hasAttribute("data-copy-value")) {
                value = copyButton.getAttribute("data-copy-value") || "";
            } else if (target && target !== "self") {
                var node = document.querySelector(target);
                if (node) {
                    value = "value" in node && node.tagName !== "CODE" ? node.value : node.textContent;
                }
            }
            if (!value) return;
            var original = copyButton.getAttribute("data-label") || copyButton.textContent;
            copyButton.setAttribute("data-label", original);
            copyText(value.trim()).then(
                function () {
                    copyButton.textContent = "已复制 ✓";
                    window.setTimeout(function () {
                        copyButton.textContent = original;
                    }, 1600);
                },
                function () {
                    copyButton.textContent = "请手动选择复制";
                    window.setTimeout(function () {
                        copyButton.textContent = original;
                    }, 2200);
                }
            );
            return;
        }

        var copyAll = event.target.closest("[data-copy-all]");
        if (copyAll) {
            event.preventDefault();
            var selector = copyAll.getAttribute("data-copy-all") || "";
            var values = Array.prototype.map
                .call(document.querySelectorAll(selector), function (node) {
                    return node.textContent.trim();
                })
                .filter(Boolean);
            if (!values.length) return;
            var originalAll = copyAll.getAttribute("data-label") || copyAll.textContent;
            copyAll.setAttribute("data-label", originalAll);
            copyText(values.join("\n")).then(
                function () {
                    copyAll.textContent = "已复制全部 ✓";
                    window.setTimeout(function () {
                        copyAll.textContent = originalAll;
                    }, 1600);
                },
                function () {
                    copyAll.textContent = "请手动选择复制";
                    window.setTimeout(function () {
                        copyAll.textContent = originalAll;
                    }, 2200);
                }
            );
            return;
        }

        var pasteButton = event.target.closest("[data-paste-placeholder]");
        if (pasteButton) {
            event.preventDefault();
            var pasteWrap = pasteButton.closest(".input-wrap");
            var pasteInput = pasteWrap ? pasteWrap.querySelector("input") : null;
            if (!pasteInput) return;
            if (navigator.clipboard && navigator.clipboard.readText) {
                navigator.clipboard.readText().then(
                    function (text) {
                        pasteInput.value = (text || "").trim();
                        pasteInput.dispatchEvent(new Event("input", { bubbles: true }));
                        pasteInput.focus();
                    },
                    function () {
                        pasteInput.focus();
                    }
                );
            } else {
                pasteInput.focus();
            }
            return;
        }

        var toggle = event.target.closest("[data-toggle-password]");
        if (toggle) {
            event.preventDefault();
            var wrap = toggle.closest(".input-wrap");
            var input = wrap ? wrap.querySelector("input") : null;
            if (!input) return;
            var show = input.type === "password";
            input.type = show ? "text" : "password";
            toggle.textContent = show ? "隐藏" : "显示";
            toggle.setAttribute("aria-pressed", show ? "true" : "false");
            input.focus();
        }
    });

    document.addEventListener("change", function (event) {
        var input = event.target.closest("[data-fill-target]");
        if (!input || input.type !== "file") return;
        var target = document.querySelector(input.getAttribute("data-fill-target"));
        if (!target || !input.files || !input.files.length) return;
        var reader = new FileReader();
        reader.onload = function () {
            target.value = String(reader.result || "");
            target.dispatchEvent(new Event("input", { bubbles: true }));
        };
        reader.readAsText(input.files[0]);
    });

    function setupOtp(root) {
        var input = root.querySelector(".otp-real");
        var cells = Array.prototype.slice.call(root.querySelectorAll(".otp-cell"));
        if (!input || !cells.length) return;

        function render() {
            var value = input.value.replace(/[^0-9]/g, "").slice(0, cells.length);
            if (value !== input.value) input.value = value;
            cells.forEach(function (cell, index) {
                cell.textContent = value.charAt(index) || "";
                cell.classList.toggle("filled", index < value.length);
                cell.classList.toggle("active", index === Math.min(value.length, cells.length - 1));
            });
        }

        input.addEventListener("input", render);
        input.addEventListener("focus", render);
        input.addEventListener("blur", function () {
            cells.forEach(function (cell) {
                cell.classList.remove("active");
            });
        });
        input.addEventListener("keydown", function (event) {
            if (event.key === "ArrowLeft" || event.key === "ArrowRight") {
                event.preventDefault();
            }
        });
        root.addEventListener("click", function () {
            input.focus();
            var end = input.value.length;
            try {
                input.setSelectionRange(end, end);
            } catch (_) {
                /* read-only or detached input */
            }
        });
        render();
    }

    function openModal(dialog) {
        if (!dialog || dialog.open) return;
        if (typeof dialog.showModal === "function") {
            dialog.showModal();
        } else {
            dialog.setAttribute("open", "");
        }
        var first = dialog.querySelector(
            'input:not([type="hidden"]):not([type="checkbox"]):not([type="radio"]), .select-trigger, select:not(.select-native), textarea'
        );
        if (first) {
            window.setTimeout(function () {
                try {
                    first.focus();
                } catch (_) {
                    /* form control may be detached */
                }
            }, 40);
        }
    }

    function enhanceDialogs() {
        Array.prototype.forEach.call(document.querySelectorAll("dialog.modal"), function (dialog) {
            if (dialog.getAttribute("data-modal-ready") === "1") return;
            dialog.setAttribute("data-modal-ready", "1");
            var head = dialog.querySelector(".card-head");
            if (head && !head.querySelector(".modal-close")) {
                var close = document.createElement("button");
                close.type = "button";
                close.className = "modal-close";
                close.setAttribute("data-modal-close", "");
                close.setAttribute("aria-label", "关闭弹窗");
                close.textContent = "×";
                head.appendChild(close);
            }
            dialog.addEventListener("click", function (event) {
                var rect = dialog.getBoundingClientRect();
                var outside = event.clientX < rect.left || event.clientX > rect.right ||
                    event.clientY < rect.top || event.clientY > rect.bottom;
                if (event.target === dialog && outside) dialog.close();
            });
            dialog.addEventListener("close", function () {
                if (window.location.hash === "#" + dialog.id) {
                    window.history.replaceState(null, "", window.location.pathname + window.location.search);
                }
            });
        });
        if (window.location.hash) {
            var initial = document.getElementById(window.location.hash.slice(1));
            if (initial && initial.tagName === "DIALOG" && initial.classList.contains("modal")) {
                openModal(initial);
            }
        }
    }

    document.addEventListener("click", function (event) {
        var closer = event.target.closest("[data-modal-close]");
        if (closer) {
            event.preventDefault();
            var dialog = closer.closest("dialog");
            if (dialog) dialog.close();
            return;
        }
        var opener = event.target.closest('a[href^="#"]');
        if (!opener) return;
        var hash = opener.getAttribute("href") || "";
        if (hash.length < 2) return;
        var target = document.getElementById(hash.slice(1));
        if (target && target.tagName === "DIALOG" && target.classList.contains("modal")) {
            event.preventDefault();
            openModal(target);
        }
    });

    function setupActionFilters() {
        Array.prototype.forEach.call(
            document.querySelectorAll("[data-action-filter]"),
            function (select) {
                var target = document.getElementById(select.getAttribute("data-action-filter"));
                if (!target) return;
                function apply() {
                    var app = select.value;
                    var current = target.value;
                    var visible = false;
                    Array.prototype.forEach.call(target.options, function (option) {
                        var owner = option.getAttribute("data-app");
                        var match = !owner || owner === app;
                        option.hidden = !match;
                        option.disabled = !match;
                        if (match && option.value === current) visible = true;
                    });
                    if (!visible) {
                        var first = Array.prototype.find.call(target.options, function (option) {
                            return !option.disabled;
                        });
                        target.value = first ? first.value : "";
                    }
                    if (target.__triadSelect) refreshSelect(target.__triadSelect);
                }
                select.addEventListener("change", apply);
                apply();
            }
        );
    }

    var selectUid = 0;
    var openSelectInstance = null;

    function optionDisplayText(option) {
        return String(option.label || option.textContent || "").replace(/\s+/g, " ").trim();
    }

    function chevronSvg() {
        var ns = "http://www.w3.org/2000/svg";
        var svg = document.createElementNS(ns, "svg");
        svg.setAttribute("class", "select-chevron");
        svg.setAttribute("viewBox", "0 0 16 16");
        svg.setAttribute("width", "14");
        svg.setAttribute("height", "14");
        svg.setAttribute("aria-hidden", "true");
        svg.setAttribute("focusable", "false");
        var path = document.createElementNS(ns, "path");
        path.setAttribute("d", "M4 6.25 8 10.25l4-4");
        path.setAttribute("fill", "none");
        path.setAttribute("stroke", "currentColor");
        path.setAttribute("stroke-width", "1.5");
        path.setAttribute("stroke-linecap", "round");
        path.setAttribute("stroke-linejoin", "round");
        svg.appendChild(path);
        return svg;
    }

    function selectedEnabledIndex(inst) {
        for (var i = 0; i < inst.entries.length; i++) {
            if (inst.entries[i].option.selected && !inst.entries[i].disabled) return i;
        }
        return -1;
    }

    function findEnabled(inst, start, step) {
        var total = inst.entries.length;
        if (!total) return -1;
        var index = start;
        for (var i = 0; i < total; i++) {
            index = (index + step + total * 2) % total;
            var entry = inst.entries[index];
            if (entry && !entry.disabled) return index;
        }
        return -1;
    }

    function syncSelect(inst) {
        var select = inst.select;
        var option = select.options[select.selectedIndex];
        var text = option ? optionDisplayText(option) : "";
        inst.valueEl.textContent = text;
        inst.trigger.title = text;
        var disabled = !!select.disabled;
        inst.trigger.disabled = disabled;
        if (disabled) {
            inst.trigger.setAttribute("aria-disabled", "true");
            if (inst.open) closeSelect(inst, false);
        } else {
            inst.trigger.removeAttribute("aria-disabled");
        }
        if (select.required) inst.trigger.setAttribute("aria-required", "true");
        else inst.trigger.removeAttribute("aria-required");
        for (var i = 0; i < inst.entries.length; i++) {
            var entry = inst.entries[i];
            var selected = entry.option.selected;
            entry.el.classList.toggle("is-selected", selected);
            entry.el.setAttribute("aria-selected", selected ? "true" : "false");
        }
    }

    function addMenuOption(inst, option) {
        if (option.hidden || option.hasAttribute("hidden")) return;
        var index = inst.entries.length;
        var text = optionDisplayText(option);
        var item = document.createElement("div");
        item.className = "select-option";
        item.id = inst.menu.id + "-opt-" + index;
        item.setAttribute("role", "option");
        item.setAttribute("data-index", String(index));
        item.setAttribute("aria-selected", option.selected ? "true" : "false");
        if (option.disabled) {
            item.classList.add("is-disabled");
            item.setAttribute("aria-disabled", "true");
        }
        if (option.selected) item.classList.add("is-selected");
        var label = document.createElement("span");
        label.className = "select-option-label";
        label.textContent = text;
        item.appendChild(label);
        item.addEventListener("mousedown", function (event) {
            event.preventDefault();
        });
        item.addEventListener("click", function (event) {
            event.preventDefault();
            event.stopPropagation();
            commitSelect(inst, index);
        });
        item.addEventListener("mouseenter", function () {
            if (inst.open && !option.disabled) setActive(inst, index, false);
        });
        inst.menu.appendChild(item);
        inst.entries.push({ option: option, el: item, text: text, disabled: !!option.disabled });
    }

    function buildMenu(inst) {
        var menu = inst.menu;
        while (menu.firstChild) menu.removeChild(menu.firstChild);
        inst.entries = [];
        var select = inst.select;
        for (var c = 0; c < select.children.length; c++) {
            var child = select.children[c];
            if (child.tagName === "OPTION") {
                addMenuOption(inst, child);
            } else if (child.tagName === "OPTGROUP") {
                var groupLabel = child.getAttribute("label") || "";
                if (groupLabel) {
                    var groupNode = document.createElement("div");
                    groupNode.className = "select-group";
                    groupNode.setAttribute("aria-hidden", "true");
                    groupNode.textContent = groupLabel;
                    menu.appendChild(groupNode);
                }
                for (var o = 0; o < child.children.length; o++) {
                    if (child.children[o].tagName === "OPTION") addMenuOption(inst, child.children[o]);
                }
            }
        }
        if (!inst.entries.length) {
            var empty = document.createElement("div");
            empty.className = "select-empty";
            empty.textContent = "暂无可选项";
            menu.appendChild(empty);
        }
    }

    function refreshSelect(inst) {
        buildMenu(inst);
        syncSelect(inst);
        if (inst.open) {
            var next = selectedEnabledIndex(inst);
            if (next < 0) next = findEnabled(inst, -1, 1);
            if (next < 0) {
                closeSelect(inst, false);
                return;
            }
            setActive(inst, next, true);
            positionMenu(inst);
        }
    }

    function setActive(inst, index, scroll) {
        var entry = inst.entries[index];
        if (!entry || entry.disabled) return;
        if (inst.active >= 0 && inst.entries[inst.active]) {
            inst.entries[inst.active].el.classList.remove("is-active");
        }
        inst.active = index;
        entry.el.classList.add("is-active");
        inst.trigger.setAttribute("aria-activedescendant", entry.el.id);
        if (scroll) {
            var menu = inst.menu;
            var itemTop = entry.el.offsetTop;
            var itemBottom = itemTop + entry.el.offsetHeight;
            if (itemTop < menu.scrollTop + 4) {
                menu.scrollTop = Math.max(0, itemTop - 6);
            } else if (itemBottom > menu.scrollTop + menu.clientHeight - 4) {
                menu.scrollTop = itemBottom - menu.clientHeight + 6;
            }
        }
    }

    function moveActive(inst, step) {
        var start = inst.active;
        var index;
        if (start < 0) {
            index = findEnabled(inst, step > 0 ? -1 : inst.entries.length, step > 0 ? 1 : -1);
        } else {
            var direction = step > 0 ? 1 : -1;
            var remaining = Math.abs(step);
            index = start;
            for (var i = 0; i < remaining; i++) {
                index = findEnabled(inst, index, direction);
                if (index < 0) break;
            }
        }
        if (index >= 0) setActive(inst, index, true);
    }

    function typeAhead(inst, char) {
        var now = Date.now();
        if (now - (inst.typeTimer || 0) > 650) inst.typeBuffer = "";
        inst.typeTimer = now;
        inst.typeBuffer = (inst.typeBuffer || "") + char.toLowerCase();
        var buffer = inst.typeBuffer;
        var total = inst.entries.length;
        if (!total) return;
        var start = inst.active >= 0 ? inst.active : 0;
        var offsetStart = buffer.length > 1 ? 0 : 1;
        for (var i = 0; i < total; i++) {
            var index = (start + offsetStart + i) % total;
            var entry = inst.entries[index];
            if (entry.disabled) continue;
            if (entry.text.toLowerCase().indexOf(buffer) === 0) {
                setActive(inst, index, true);
                return;
            }
        }
    }

    function isPrintableKey(event) {
        return !!(event.key && event.key.length === 1 && !event.ctrlKey && !event.metaKey && !event.altKey);
    }

    function positionMenu(inst) {
        if (!inst.open) return;
        var trigger = inst.trigger;
        var menu = inst.menu;
        var rect = trigger.getBoundingClientRect();
        var vw = window.innerWidth || document.documentElement.clientWidth;
        var vh = window.innerHeight || document.documentElement.clientHeight;
        var gap = 6;
        var margin = 8;
        var width = Math.max(rect.width, 168);
        width = Math.min(width, 380, vw - margin * 2);
        var below = vh - rect.bottom - gap - margin;
        var above = rect.top - gap - margin;
        var placeAbove = below < 150 && above > below;
        var available = placeAbove ? above : below;
        var maxHeight = Math.max(72, Math.min(320, available));
        menu.style.width = Math.round(width) + "px";
        menu.style.maxHeight = Math.round(maxHeight) + "px";
        var left = rect.left;
        if (left + width > vw - margin) left = vw - margin - width;
        if (left < margin) left = margin;
        var menuHeight = Math.min(menu.offsetHeight || 0, maxHeight);
        var top = placeAbove ? rect.top - gap - menuHeight : rect.bottom + gap;
        if (!placeAbove && top + menuHeight > vh - margin) top = vh - margin - menuHeight;
        if (top < margin) top = margin;
        menu.style.left = Math.round(left) + "px";
        menu.style.top = Math.round(top) + "px";
        menu.classList.toggle("is-above", placeAbove);
    }

    function openSelectMenu(inst) {
        if (inst.open || inst.select.disabled) return;
        if (openSelectInstance && openSelectInstance !== inst) closeSelect(openSelectInstance, false);
        buildMenu(inst);
        syncSelect(inst);
        if (!inst.entries.length) return;
        var selected = selectedEnabledIndex(inst);
        if (selected < 0) selected = findEnabled(inst, -1, 1);
        if (selected < 0) return;
        inst.open = true;
        openSelectInstance = inst;
        inst.active = -1;
        inst.shell.classList.add("is-open");
        inst.menu.classList.add("is-open");
        inst.trigger.setAttribute("aria-expanded", "true");
        var host = inst.trigger.closest("dialog") || document.body;
        if (inst.menu.parentNode !== host) host.appendChild(inst.menu);
        inst.menu.style.visibility = "hidden";
        var popoverShown = false;
        if (typeof inst.menu.showPopover === "function") {
            try {
                inst.menu.showPopover();
                popoverShown = true;
            } catch (_) {
                popoverShown = false;
            }
        }
        if (!popoverShown) {
            var fallbackHost = inst.trigger.closest("dialog[open]") || document.body;
            if (inst.menu.parentNode !== fallbackHost) fallbackHost.appendChild(inst.menu);
        }
        positionMenu(inst);
        inst.menu.style.visibility = "";
        setActive(inst, selected, true);
    }

    function closeSelect(inst, refocus) {
        if (!inst.open) return;
        inst.open = false;
        if (openSelectInstance === inst) openSelectInstance = null;
        inst.shell.classList.remove("is-open");
        inst.menu.classList.remove("is-open", "is-above");
        inst.trigger.setAttribute("aria-expanded", "false");
        inst.trigger.removeAttribute("aria-activedescendant");
        if (typeof inst.menu.hidePopover === "function") {
            try {
                if (inst.menu.matches(":popover-open")) inst.menu.hidePopover();
            } catch (_) {
                /* ignore unsupported popover states */
            }
        }
        inst.active = -1;
        if (refocus) {
            try {
                inst.trigger.focus();
            } catch (_) {
                /* trigger may be detached */
            }
        }
    }

    function commitSelect(inst, index) {
        var entry = inst.entries[index];
        if (!entry || entry.disabled) return;
        var select = inst.select;
        var changed = select.value !== entry.option.value;
        if (changed) select.value = entry.option.value;
        inst.shell.classList.remove("is-invalid");
        syncSelect(inst);
        closeSelect(inst, true);
        if (changed) {
            select.dispatchEvent(new Event("input", { bubbles: true }));
            select.dispatchEvent(new Event("change", { bubbles: true }));
        }
    }

    function bindSelectEvents(inst) {
        var select = inst.select;
        var trigger = inst.trigger;

        trigger.addEventListener("click", function (event) {
            event.preventDefault();
            if (inst.open) closeSelect(inst, true);
            else openSelectMenu(inst);
        });

        trigger.addEventListener("keydown", function (event) {
            if (event.isComposing) return;
            var key = event.key;
            if (!inst.open) {
                if (key === "ArrowDown" || key === "ArrowUp" || key === "Enter" || key === " " || key === "Spacebar") {
                    event.preventDefault();
                    openSelectMenu(inst);
                    return;
                }
                if (isPrintableKey(event)) {
                    event.preventDefault();
                    openSelectMenu(inst);
                    if (inst.open) typeAhead(inst, key);
                }
                return;
            }
            if (key === "Tab") {
                closeSelect(inst, false);
                return;
            }
            if (key === "Escape") {
                event.preventDefault();
                event.stopPropagation();
                closeSelect(inst, true);
                return;
            }
            if (key === "ArrowDown") {
                event.preventDefault();
                event.stopPropagation();
                moveActive(inst, 1);
                return;
            }
            if (key === "ArrowUp") {
                event.preventDefault();
                event.stopPropagation();
                moveActive(inst, -1);
                return;
            }
            if (key === "Home") {
                event.preventDefault();
                setActive(inst, findEnabled(inst, -1, 1), true);
                return;
            }
            if (key === "End") {
                event.preventDefault();
                setActive(inst, findEnabled(inst, inst.entries.length, -1), true);
                return;
            }
            if (key === "PageDown") {
                event.preventDefault();
                moveActive(inst, 5);
                return;
            }
            if (key === "PageUp") {
                event.preventDefault();
                moveActive(inst, -5);
                return;
            }
            if (key === "Enter" || key === " " || key === "Spacebar") {
                event.preventDefault();
                event.stopPropagation();
                if (inst.active >= 0) commitSelect(inst, inst.active);
                else closeSelect(inst, true);
                return;
            }
            if (isPrintableKey(event)) {
                event.preventDefault();
                typeAhead(inst, key);
            }
        });

        select.addEventListener("change", function () {
            inst.shell.classList.remove("is-invalid");
            syncSelect(inst);
        });
        select.addEventListener("input", function () {
            syncSelect(inst);
        });
        select.addEventListener("invalid", function () {
            inst.shell.classList.add("is-invalid");
        });
        if (select.form) {
            select.form.addEventListener("reset", function () {
                window.setTimeout(function () {
                    inst.shell.classList.remove("is-invalid");
                    syncSelect(inst);
                }, 0);
            });
        }
        var hostDialog = trigger.closest("dialog");
        if (hostDialog) {
            hostDialog.addEventListener("close", function () {
                if (inst.open) closeSelect(inst, false);
            });
        }
        if (typeof MutationObserver === "function") {
            var observer = new MutationObserver(function () {
                refreshSelect(inst);
            });
            observer.observe(select, {
                attributes: true,
                attributeFilter: ["hidden", "disabled", "label", "selected"],
                childList: true,
                subtree: true,
                characterData: true
            });
        }
    }

    function enhanceSelect(select) {
        if (select.getAttribute("data-select-ready") === "1") return;
        if (select.multiple || (select.size && select.size > 1)) return;
        select.setAttribute("data-select-ready", "1");

        var id = select.id;
        if (!id) {
            do {
                selectUid += 1;
                id = "triad-select-" + selectUid;
            } while (document.getElementById(id));
            select.id = id;
        }

        var label = select.labels && select.labels.length ? select.labels[0] : null;
        var labelId = "";
        var hiddenLabelText = "";
        if (label) {
            if (!label.id) label.id = id + "-label";
            labelId = label.id;
        } else {
            hiddenLabelText = select.getAttribute("aria-label") || select.getAttribute("title") || select.getAttribute("name") || "选择项";
        }

        var shell = document.createElement("div");
        shell.className = "select-shell";
        select.parentNode.insertBefore(shell, select);
        shell.appendChild(select);
        select.classList.add("select-native");
        select.setAttribute("tabindex", "-1");
        select.setAttribute("aria-hidden", "true");

        if (hiddenLabelText) {
            var hiddenLabel = document.createElement("span");
            hiddenLabel.id = id + "-label";
            hiddenLabel.hidden = true;
            hiddenLabel.textContent = hiddenLabelText;
            shell.appendChild(hiddenLabel);
            labelId = hiddenLabel.id;
        }

        var trigger = document.createElement("button");
        trigger.type = "button";
        trigger.className = "select-trigger";
        trigger.id = id + "-trigger";
        trigger.setAttribute("role", "combobox");
        trigger.setAttribute("aria-haspopup", "listbox");
        trigger.setAttribute("aria-expanded", "false");
        trigger.setAttribute("aria-controls", id + "-menu");
        if (labelId) trigger.setAttribute("aria-describedby", labelId);

        var valueEl = document.createElement("span");
        valueEl.className = "select-value";
        valueEl.id = id + "-value";
        trigger.appendChild(valueEl);
        trigger.appendChild(chevronSvg());
        shell.appendChild(trigger);

        var menu = document.createElement("div");
        menu.className = "select-menu";
        menu.id = id + "-menu";
        menu.setAttribute("role", "listbox");
        menu.setAttribute("popover", "manual");
        document.body.appendChild(menu);

        var inst = {
            select: select,
            shell: shell,
            trigger: trigger,
            valueEl: valueEl,
            menu: menu,
            entries: [],
            open: false,
            active: -1,
            typeBuffer: "",
            typeTimer: 0
        };
        select.__triadSelect = inst;

        if (label) {
            label.addEventListener("click", function (event) {
                if (event.target && event.target.closest && event.target.closest("a, button, input, select, textarea")) return;
                event.preventDefault();
                trigger.focus();
            });
        }

        bindSelectEvents(inst);
        buildMenu(inst);
        syncSelect(inst);
    }

    function enhanceSelects(root) {
        var scope = root && root.querySelectorAll ? root : document;
        Array.prototype.forEach.call(scope.querySelectorAll("select"), enhanceSelect);
    }

    function teardownSelects(root) {
        if (!root || !root.querySelectorAll) return;
        Array.prototype.forEach.call(root.querySelectorAll("select[data-select-ready='1']"), function (select) {
            var inst = select.__triadSelect;
            if (!inst) return;
            if (openSelectInstance === inst) closeSelect(inst, false);
            if (inst.menu && inst.menu.parentNode) inst.menu.parentNode.removeChild(inst.menu);
            try {
                delete select.__triadSelect;
            } catch (_) {
                select.__triadSelect = undefined;
            }
            select.removeAttribute("data-select-ready");
        });
    }

    var selectDismissReady = false;
    function setupSelectDismiss() {
        if (selectDismissReady) return;
        selectDismissReady = true;
        document.addEventListener("click", function (event) {
            if (!openSelectInstance) return;
            if (openSelectInstance.trigger.contains(event.target) || openSelectInstance.menu.contains(event.target)) return;
            closeSelect(openSelectInstance, false);
        });
        document.addEventListener("keydown", function (event) {
            if (event.key === "Escape" && openSelectInstance && !event.defaultPrevented) {
                closeSelect(openSelectInstance, true);
            }
        });
        window.addEventListener("resize", function () {
            if (openSelectInstance) positionMenu(openSelectInstance);
        });
        window.addEventListener("scroll", function (event) {
            if (!openSelectInstance) return;
            var inst = openSelectInstance;
            if (event.target === inst.menu || (event.target && inst.menu.contains && inst.menu.contains(event.target))) return;
            var rect = inst.trigger.getBoundingClientRect();
            if (rect.bottom < 0 || rect.top > (window.innerHeight || 0)) {
                closeSelect(inst, false);
                return;
            }
            positionMenu(inst);
        }, true);
    }

    /* ---------- Capability manifest editor ---------- */
    var CAP_ATTR_TYPES = ["string", "uuid", "boolean", "integer"];
    var CAP_TYPE_LABELS = {
        string: "文本 (string)",
        uuid: "唯一标识 (uuid)",
        boolean: "布尔 (boolean)",
        integer: "整数 (integer)"
    };
    var CAP_OPS = ["eq", "in", "eq_subject"];
    var CAP_OP_LABELS = {
        eq: "相等 (eq)",
        in: "属于集合 (in)",
        eq_subject: "等于当前主体 (eq_subject)"
    };
    var capUidSeq = 0;

    function setupCapabilityEditor(editor) {
        var formRoot = editor.querySelector("#cap-form-root");
        var form = editor.querySelector("#cap-publish-form");
        var panelForm = editor.querySelector("#cap-panel-form");
        var panelJson = editor.querySelector("#cap-panel-json");
        var textarea = editor.querySelector("#cap-manifest");
        var banner = editor.querySelector("#cap-banner");
        var statusEl = editor.querySelector("#cap-status");
        var issuesEl = editor.querySelector("#cap-issues");
        var jsonErrorEl = editor.querySelector("#cap-json-error");
        var modeInput = editor.querySelector("#cap-editor-mode");
        var publishBtn = editor.querySelector("#cap-publish-btn");
        var formTab = editor.querySelector('[data-cap-mode="form"]');
        var jsonTab = editor.querySelector('[data-cap-mode="json"]');
        var organizationsHost = editor.querySelector("#cap-organizations");
        if (!formRoot || !form || !panelForm || !panelJson || !textarea) return;

        var state = {
            editable: editor.getAttribute("data-cap-editable") === "1",
            mode: editor.getAttribute("data-cap-initial-mode") === "json" ? "json" : "form",
            model: capEmptyModel(),
            errors: [],
            jsonError: null,
            jsonPending: false,
            jsonTimer: null,
            formNeedsRender: true,
            openPushdown: {},
            adv: { attributes: false, menu_items: false },
            organizations: []
        };

        if (organizationsHost) {
            try {
                var rawOrgs = JSON.parse(organizationsHost.value || "[]");
                state.organizations = rawOrgs.map(function (entry) {
                    if (Array.isArray(entry)) return { id: String(entry[0]), name: String(entry[1]) };
                    return { id: String(entry.id), name: String(entry.name) };
                });
            } catch (_) {
                state.organizations = [];
            }
        }

        function capUid(prefix) {
            capUidSeq += 1;
            return prefix + capUidSeq;
        }

        function capEsc(value) {
            return String(value == null ? "" : value)
                .replace(/&/g, "&amp;")
                .replace(/</g, "&lt;")
                .replace(/>/g, "&gt;")
                .replace(/"/g, "&quot;")
                .replace(/'/g, "&#39;");
        }

        function capHas(obj, key) {
            return Object.prototype.hasOwnProperty.call(obj, key);
        }

        function capIsObject(value) {
            return value !== null && typeof value === "object" && !Array.isArray(value);
        }

        function capIsUuid(value) {
            if (typeof value !== "string") return false;
            var raw = value.trim();
            if (/^urn:uuid:/i.test(raw)) raw = raw.slice(9);
            if (raw.charAt(0) === "{" && raw.charAt(raw.length - 1) === "}") raw = raw.slice(1, -1);
            return /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(raw)
                || /^[0-9a-fA-F]{32}$/.test(raw);
        }

        function capEmptyAttribute() {
            return { _uid: capUid("at"), name: "", type: "string", source: "state", nullable: false };
        }

        function capEmptyResource() {
            return { _uid: capUid("rt"), id: "", attributes: [capEmptyAttribute()] };
        }

        function capEmptyAction() {
            return { _uid: capUid("ac"), id: "", resource_type: "", pushdown: null };
        }

        function capEmptyTarget() {
            return { _uid: capUid("tg"), page: "" };
        }

        function capEmptyItem() {
            return { _uid: capUid("mi"), id: "", parent_id: null, label: "", page: "", position: 0, visible_to: "all", organization_id: null };
        }

        function capEmptyModel() {
            return { actions: [], resource_types: [], menu_targets: [], menu_items: [] };
        }

        function capModelFromRaw(raw) {
            var model = capEmptyModel();
            model.actions = raw.actions.map(function (action) {
                return {
                    _uid: capUid("ac"),
                    id: action.id,
                    resource_type: action.resource_type,
                    pushdown: action.pushdown ? { attributes: action.pushdown.attributes.slice(), ops: action.pushdown.ops.slice() } : null
                };
            });
            model.resource_types = raw.resource_types.map(function (rt) {
                return {
                    _uid: capUid("rt"),
                    id: rt.id,
                    attributes: rt.attributes.map(function (attr) {
                        return { _uid: capUid("at"), name: attr.name, type: attr.type, source: attr.source, nullable: !!attr.nullable };
                    })
                };
            });
            model.menu_targets = raw.menu_targets.map(function (target) {
                return { _uid: capUid("tg"), page: target.page };
            });
            model.menu_items = raw.menu_items.map(function (item) {
                return {
                    _uid: capUid("mi"),
                    id: item.id,
                    parent_id: item.parent_id == null ? null : item.parent_id,
                    label: item.label,
                    page: item.page,
                    position: item.position,
                    visible_to: item.visible_to,
                    organization_id: item.organization_id == null ? null : item.organization_id
                };
            });
            return model;
        }

        function capIntValue(value, fallback) {
            if (typeof value === "number") {
                return (isFinite(value) && Math.floor(value) === value && value >= -2147483648 && value <= 2147483647) ? value : fallback;
            }
            if (typeof value === "string") {
                var raw = value.trim();
                if (!/^-?\d+$/.test(raw)) return fallback;
                var num = Number(raw);
                return (num >= -2147483648 && num <= 2147483647) ? num : fallback;
            }
            return fallback;
        }

        function capSerialize(model) {
            return {
                actions: model.actions.map(function (action) {
                    var out = { id: action.id, resource_type: action.resource_type };
                    if (action.pushdown) out.pushdown = { attributes: action.pushdown.attributes.slice(), ops: action.pushdown.ops.slice() };
                    return out;
                }),
                resource_types: model.resource_types.map(function (rt) {
                    return {
                        id: rt.id,
                        attributes: rt.attributes.map(function (attr) {
                            return { name: attr.name, type: attr.type, source: attr.source, nullable: !!attr.nullable };
                        })
                    };
                }),
                menu_targets: model.menu_targets.map(function (target) {
                    return { page: target.page };
                }),
                menu_items: model.menu_items.map(function (item) {
                    return {
                        id: item.id,
                        parent_id: item.parent_id === "" || item.parent_id == null ? null : item.parent_id,
                        label: item.label,
                        page: item.page,
                        position: capIntValue(item.position, 0),
                        visible_to: item.visible_to,
                        organization_id: item.organization_id === "" || item.organization_id == null ? null : item.organization_id
                    };
                })
            };
        }

        function capPretty(model) {
            return JSON.stringify(capSerialize(model), null, 2);
        }

        function capJsonPosition(text, position) {
            var clamped = Math.max(0, Math.min(position, text.length));
            var before = text.slice(0, clamped).split("\n");
            return { line: before.length, column: before[before.length - 1].length + 1 };
        }

        function capPlanRaw(root) {
            if (!capIsObject(root)) return { error: "清单必须是一个 JSON 对象。" };
            var i;
            var j;
            var topKeys = ["actions", "resource_types", "menu_targets", "menu_items"];
            var keys = Object.keys(root);
            for (i = 0; i < keys.length; i++) {
                if (topKeys.indexOf(keys[i]) < 0) return { error: "不支持的字段 " + keys[i] + "。" };
            }
            if (!capHas(root, "actions")) return { error: "缺少必填字段 actions。" };
            if (!capHas(root, "resource_types")) return { error: "缺少必填字段 resource_types。" };
            if (!Array.isArray(root.actions)) return { error: "字段 actions 必须是数组。" };
            if (!Array.isArray(root.resource_types)) return { error: "字段 resource_types 必须是数组。" };
            var rawTargets = capHas(root, "menu_targets") ? root.menu_targets : [];
            if (!Array.isArray(rawTargets)) return { error: "字段 menu_targets 必须是数组。" };
            var rawItems = capHas(root, "menu_items") ? root.menu_items : [];
            if (!Array.isArray(rawItems)) return { error: "字段 menu_items 必须是数组。" };

            var actions = [];
            for (i = 0; i < root.actions.length; i++) {
                var action = root.actions[i];
                if (!capIsObject(action)) return { error: "actions[" + i + "] 必须是对象。" };
                var aKeys = Object.keys(action);
                for (j = 0; j < aKeys.length; j++) {
                    if (["id", "resource_type", "pushdown"].indexOf(aKeys[j]) < 0) {
                        return { error: "actions[" + i + "] 包含不支持的字段 " + aKeys[j] + "。" };
                    }
                }
                if (typeof action.id !== "string") return { error: "actions[" + i + "].id 必须是字符串。" };
                if (typeof action.resource_type !== "string") return { error: "actions[" + i + "].resource_type 必须是字符串。" };
                var pushdown = null;
                if (capHas(action, "pushdown") && action.pushdown !== null) {
                    if (!capIsObject(action.pushdown)) return { error: "actions[" + i + "].pushdown 必须是对象、null 或省略。" };
                    var pKeys = Object.keys(action.pushdown);
                    for (j = 0; j < pKeys.length; j++) {
                        if (pKeys[j] !== "attributes" && pKeys[j] !== "ops") {
                            return { error: "actions[" + i + "].pushdown 包含不支持的字段 " + pKeys[j] + "。" };
                        }
                    }
                    if (!Array.isArray(action.pushdown.attributes)) return { error: "actions[" + i + "].pushdown.attributes 必须是字符串数组。" };
                    if (!Array.isArray(action.pushdown.ops)) return { error: "actions[" + i + "].pushdown.ops 必须是字符串数组。" };
                    var pdAttrs = [];
                    for (j = 0; j < action.pushdown.attributes.length; j++) {
                        if (typeof action.pushdown.attributes[j] !== "string") return { error: "actions[" + i + "].pushdown.attributes[" + j + "] 必须是字符串。" };
                        pdAttrs.push(action.pushdown.attributes[j]);
                    }
                    var pdOps = [];
                    for (j = 0; j < action.pushdown.ops.length; j++) {
                        if (typeof action.pushdown.ops[j] !== "string") return { error: "actions[" + i + "].pushdown.ops[" + j + "] 必须是字符串。" };
                        pdOps.push(action.pushdown.ops[j]);
                    }
                    pushdown = { attributes: pdAttrs, ops: pdOps };
                }
                actions.push({ id: action.id, resource_type: action.resource_type, pushdown: pushdown });
            }

            var resources = [];
            for (i = 0; i < root.resource_types.length; i++) {
                var rt = root.resource_types[i];
                if (!capIsObject(rt)) return { error: "resource_types[" + i + "] 必须是对象。" };
                var rKeys = Object.keys(rt);
                for (j = 0; j < rKeys.length; j++) {
                    if (rKeys[j] !== "id" && rKeys[j] !== "attributes") {
                        return { error: "resource_types[" + i + "] 包含不支持的字段 " + rKeys[j] + "。" };
                    }
                }
                if (typeof rt.id !== "string") return { error: "resource_types[" + i + "].id 必须是字符串。" };
                if (!Array.isArray(rt.attributes)) return { error: "resource_types[" + i + "].attributes 必须是数组。" };
                var attrs = [];
                for (j = 0; j < rt.attributes.length; j++) {
                    var attr = rt.attributes[j];
                    var apath = "resource_types[" + i + "].attributes[" + j + "]";
                    if (!capIsObject(attr)) return { error: apath + " 必须是对象。" };
                    var atKeys = Object.keys(attr);
                    for (var k = 0; k < atKeys.length; k++) {
                        if (["name", "type", "source", "nullable"].indexOf(atKeys[k]) < 0) {
                            return { error: apath + " 包含不支持的字段 " + atKeys[k] + "。" };
                        }
                    }
                    if (typeof attr.name !== "string") return { error: apath + ".name 必须是字符串。" };
                    if (typeof attr.type !== "string") return { error: apath + ".type 必须是字符串。" };
                    if (typeof attr.source !== "string") return { error: apath + ".source 必须是字符串。" };
                    if (capHas(attr, "nullable") && typeof attr.nullable !== "boolean") return { error: apath + ".nullable 必须是布尔值。" };
                    attrs.push({ name: attr.name, type: attr.type, source: attr.source, nullable: attr.nullable === true });
                }
                resources.push({ id: rt.id, attributes: attrs });
            }

            var targets = [];
            for (i = 0; i < rawTargets.length; i++) {
                var target = rawTargets[i];
                if (!capIsObject(target)) return { error: "menu_targets[" + i + "] 必须是对象。" };
                var tKeys = Object.keys(target);
                for (j = 0; j < tKeys.length; j++) {
                    if (tKeys[j] !== "page") return { error: "menu_targets[" + i + "] 包含不支持的字段 " + tKeys[j] + "。" };
                }
                if (typeof target.page !== "string") return { error: "menu_targets[" + i + "].page 必须是字符串。" };
                targets.push({ page: target.page });
            }

            var menuItems = [];
            for (i = 0; i < rawItems.length; i++) {
                var item = rawItems[i];
                var mpath = "menu_items[" + i + "]";
                if (!capIsObject(item)) return { error: mpath + " 必须是对象。" };
                var mKeys = Object.keys(item);
                for (j = 0; j < mKeys.length; j++) {
                    if (["id", "parent_id", "label", "page", "position", "visible_to", "organization_id"].indexOf(mKeys[j]) < 0) {
                        return { error: mpath + " 包含不支持的字段 " + mKeys[j] + "。" };
                    }
                }
                if (typeof item.id !== "string") return { error: mpath + ".id 必须是字符串。" };
                if (typeof item.label !== "string") return { error: mpath + ".label 必须是字符串。" };
                if (typeof item.page !== "string") return { error: mpath + ".page 必须是字符串。" };
                var parentId = null;
                if (capHas(item, "parent_id") && item.parent_id !== null) {
                    if (typeof item.parent_id !== "string") return { error: mpath + ".parent_id 必须是字符串或 null。" };
                    parentId = item.parent_id;
                }
                var position = 0;
                if (capHas(item, "position")) {
                    if (typeof item.position !== "number" || !isFinite(item.position) || Math.floor(item.position) !== item.position || item.position < -2147483648 || item.position > 2147483647) {
                        return { error: mpath + ".position 必须是 32 位整数。" };
                    }
                    position = item.position;
                }
                var visibleTo = "all";
                if (capHas(item, "visible_to")) {
                    if (typeof item.visible_to !== "string") return { error: mpath + ".visible_to 必须是字符串。" };
                    visibleTo = item.visible_to;
                }
                var orgId = null;
                if (capHas(item, "organization_id") && item.organization_id !== null) {
                    if (typeof item.organization_id !== "string" || !capIsUuid(item.organization_id)) {
                        return { error: mpath + ".organization_id 必须是有效的 UUID 或 null。" };
                    }
                    orgId = item.organization_id;
                }
                menuItems.push({
                    id: item.id,
                    parent_id: parentId,
                    label: item.label,
                    page: item.page,
                    position: position,
                    visible_to: visibleTo,
                    organization_id: orgId
                });
            }
            return { manifest: { actions: actions, resource_types: resources, menu_targets: targets, menu_items: menuItems } };
        }

        function capParseText(text) {
            var parsed;
            try {
                parsed = JSON.parse(text);
            } catch (error) {
                var raw = String(error && error.message ? error.message : error);
                var loc = null;
                var m = raw.match(/line (\d+) column (\d+)/i);
                if (m) loc = { line: Number(m[1]), column: Number(m[2]) };
                else {
                    var p = raw.match(/position (\d+)/i);
                    if (p) loc = capJsonPosition(text, Number(p[1]));
                }
                return { ok: false, error: { kind: "syntax", message: raw, line: loc ? loc.line : null, column: loc ? loc.column : null } };
            }
            var normalized = capPlanRaw(parsed);
            if (normalized.error) return { ok: false, error: { kind: "structure", message: normalized.error } };
            return { ok: true, raw: normalized.manifest };
        }

        function capSyntaxDetail(raw) {
            if (/Unexpected end of JSON input/i.test(raw)) return "JSON 内容不完整，可能存在未闭合的括号、引号或逗号";
            if (/Expected property name/i.test(raw)) return "对象属性名需要用双引号包裹";
            if (/Expected ',' or/i.test(raw)) return "缺少逗号或闭合符号";
            if (/Unexpected token/i.test(raw)) return "存在不合法符号或缺少逗号";
            return raw;
        }

        function capJsonErrorText(error) {
            if (!error) return "";
            if (error.kind === "syntax") {
                var where = error.line ? "（第 " + error.line + " 行第 " + error.column + " 列）" : "";
                return "JSON 语法错误" + where + "：" + capSyntaxDetail(error.message);
            }
            return "JSON 结构错误：" + error.message;
        }

        function capCheckText(value, max, label) {
            var text = typeof value === "string" ? value : "";
            if (text.length === 0) return label + "不能为空";
            var count = 0;
            for (var i = 0; i < text.length; i++) {
                var code = text.charCodeAt(i);
                if (code >= 0xD800 && code <= 0xDBFF && i + 1 < text.length) {
                    var next = text.charCodeAt(i + 1);
                    if (next >= 0xDC00 && next <= 0xDFFF) i++;
                }
                count += 1;
            }
            if (count > max) return label + "不能超过 " + max + " 个字符";
            if (text.trim() !== text) return label + "首尾不能有空格";
            if (/[\u0000-\u001F\u007F-\u009F]/.test(text)) return label + "不能包含控制字符";
            return null;
        }

        function capFirstResource(model, id) {
            if (id === "") return null;
            for (var i = 0; i < model.resource_types.length; i++) {
                if (model.resource_types[i].id === id) return model.resource_types[i];
            }
            return null;
        }

        function capValidate(model) {
            var errors = [];
            function add(path, message) {
                errors.push({ path: path, message: message });
            }
            if (model.actions.length === 0) add("actions", "清单至少要登记一个动作");
            if (model.resource_types.length === 0) add("resource_types", "清单至少要登记一个资源类型");

            var rtGroups = {};
            model.resource_types.forEach(function (rt, i) {
                var idMsg = capCheckText(rt.id, 100, "资源类型标识");
                if (idMsg) add("resource_types." + i + ".id", idMsg);
                if (rt.id !== "") (rtGroups[rt.id] = rtGroups[rt.id] || []).push(i);
                if (rt.attributes.length === 0) add("resource_types." + i + ".attributes", "资源类型至少要登记一个属性");
                var nameGroups = {};
                rt.attributes.forEach(function (attr, j) {
                    var base = "resource_types." + i + ".attributes." + j;
                    var nameMsg = capCheckText(attr.name, 100, "属性名称");
                    if (nameMsg) add(base + ".name", nameMsg);
                    var sourceMsg = capCheckText(attr.source, 100, "属性来源");
                    if (sourceMsg) add(base + ".source", sourceMsg);
                    if (CAP_ATTR_TYPES.indexOf(attr.type) < 0) add(base + ".type", "属性类型只支持 string、uuid、boolean 或 integer");
                    if (attr.name !== "") (nameGroups[attr.name] = nameGroups[attr.name] || []).push(j);
                });
                Object.keys(nameGroups).forEach(function (name) {
                    if (nameGroups[name].length > 1) {
                        nameGroups[name].forEach(function (j) {
                            add("resource_types." + i + ".attributes." + j + ".name", "同一资源类型的属性名称重复");
                        });
                    }
                });
            });
            Object.keys(rtGroups).forEach(function (id) {
                if (rtGroups[id].length > 1) {
                    rtGroups[id].forEach(function (i) {
                        add("resource_types." + i + ".id", "资源类型标识重复");
                    });
                }
            });

            var actionGroups = {};
            model.actions.forEach(function (action, i) {
                var base = "actions." + i;
                var idMsg = capCheckText(action.id, 100, "动作标识");
                if (idMsg) add(base + ".id", idMsg);
                if (action.id !== "") (actionGroups[action.id] = actionGroups[action.id] || []).push(i);
                var resource = capFirstResource(model, action.resource_type);
                if (action.resource_type === "") add(base + ".resource_type", "请选择资源类型");
                else if (!resource) add(base + ".resource_type", "动作引用了未登记的资源类型");
                if (action.pushdown) {
                    var pd = action.pushdown;
                    if (pd.attributes.length === 0 || pd.ops.length === 0) add(base + ".pushdown", "下推能力至少要声明一个属性和一种比较方式");
                    if (resource) {
                        var attrOk = pd.attributes.every(function (name) {
                            return resource.attributes.some(function (attr) { return attr.name === name; });
                        });
                        if (!attrOk) add(base + ".pushdown.attributes", "下推能力引用了未登记的资源属性");
                    }
                    if (pd.ops.some(function (op) { return CAP_OPS.indexOf(op) < 0; })) {
                        add(base + ".pushdown.ops", "下推能力声明了不支持的比较方式");
                    }
                }
            });
            Object.keys(actionGroups).forEach(function (id) {
                if (actionGroups[id].length > 1) {
                    actionGroups[id].forEach(function (i) {
                        add("actions." + i + ".id", "动作标识重复");
                    });
                }
            });

            var pageGroups = {};
            var declaredPages = {};
            model.menu_targets.forEach(function (target, i) {
                var msg = capCheckText(target.page, 250, "页面路径");
                if (msg) add("menu_targets." + i + ".page", msg);
                if (target.page !== "") {
                    (pageGroups[target.page] = pageGroups[target.page] || []).push(i);
                    declaredPages[target.page] = true;
                }
            });
            Object.keys(pageGroups).forEach(function (page) {
                if (pageGroups[page].length > 1) {
                    pageGroups[page].forEach(function (i) {
                        add("menu_targets." + i + ".page", "菜单目标页面重复");
                    });
                }
            });

            var itemGroups = {};
            model.menu_items.forEach(function (item, i) {
                var base = "menu_items." + i;
                var idMsg = capCheckText(item.id, 100, "菜单项标识");
                if (idMsg) add(base + ".id", idMsg);
                var labelMsg = capCheckText(item.label, 100, "菜单项名称");
                if (labelMsg) add(base + ".label", labelMsg);
                var pageMsg = capCheckText(item.page, 250, "菜单项页面");
                if (pageMsg) add(base + ".page", pageMsg);
                if (item.id !== "") (itemGroups[item.id] = itemGroups[item.id] || []).push(i);
                if (item.page === "") add(base + ".page", "请选择页面目标");
                else if (!declaredPages[item.page]) add(base + ".page", "菜单项指向的页面未在菜单目标中登记");
                if (item.parent_id !== null && item.parent_id === item.id && item.id !== "") {
                    add(base + ".parent_id", "菜单项不能以自身作为上级");
                }
                var hasOrg = item.organization_id !== null && item.organization_id !== "";
                var visOk = (item.visible_to === "all" && !hasOrg) || (item.visible_to === "organization" && hasOrg);
                if (!visOk) {
                    if (item.visible_to === "organization" && !hasOrg) add(base + ".organization_id", "请选择可见机构");
                    else add(base + ".visible_to", "菜单项可见范围与机构必须匹配");
                }
                var posOk = (typeof item.position === "number" && isFinite(item.position) && Math.floor(item.position) === item.position && item.position >= -2147483648 && item.position <= 2147483647)
                    || (typeof item.position === "string" && /^-?\d+$/.test(item.position.trim()) && Number(item.position) >= -2147483648 && Number(item.position) <= 2147483647);
                if (!posOk) add(base + ".position", "顺序必须是 -2147483648 到 2147483647 之间的整数");
            });
            Object.keys(itemGroups).forEach(function (id) {
                if (itemGroups[id].length > 1) {
                    itemGroups[id].forEach(function (i) {
                        add("menu_items." + i + ".id", "菜单项标识重复");
                    });
                }
            });

            var idIndex = {};
            model.menu_items.forEach(function (item, i) {
                if (item.id !== "" && !capHas(idIndex, item.id)) idIndex[item.id] = i;
            });
            model.menu_items.forEach(function (item, i) {
                if (item.parent_id !== null && item.parent_id !== "" && item.parent_id !== item.id && !capHas(idIndex, item.parent_id)) {
                    add("menu_items." + i + ".parent_id", "菜单项的上级未在清单中登记");
                }
            });
            model.menu_items.forEach(function (item, i) {
                if (!item.parent_id || item.parent_id === item.id) return;
                var seen = {};
                var current = item.parent_id;
                var steps = 0;
                while (current !== null && current !== "" && steps < model.menu_items.length + 2) {
                    if (capHas(seen, current)) {
                        add("menu_items." + i + ".parent_id", "菜单项的上级关系存在循环");
                        return;
                    }
                    seen[current] = true;
                    if (!capHas(idIndex, current)) return;
                    var parent = model.menu_items[idIndex[current]];
                    current = parent.parent_id;
                    steps += 1;
                }
            });
            return errors;
        }

        function capRecompute() {
            state.errors = capValidate(state.model);
        }

        function capGetPath(model, path) {
            var parts = path.split(".");
            var node = model;
            for (var i = 0; i < parts.length; i++) {
                if (node == null) return undefined;
                node = node[parts[i]];
            }
            return node;
        }

        function capSetPath(model, path, value) {
            var parts = path.split(".");
            var node = model;
            for (var i = 0; i < parts.length - 1; i++) node = node[parts[i]];
            node[parts[parts.length - 1]] = value;
        }

        function capName(value, fallback) {
            return value === "" || value == null ? fallback : String(value);
        }

        function capIssueLabel(path) {
            var parts = path.split(".");
            if (path === "resource_types") return "资源类型";
            if (path === "actions") return "动作";
            if (parts[0] === "resource_types") {
                var i = Number(parts[1]);
                var rt = state.model.resource_types[i] || {};
                var label = "资源类型 " + capName(rt.id, "#" + (i + 1));
                if (parts[2] === "attributes") {
                    if (parts[3] === undefined) return label + " · 属性列表";
                    var j = Number(parts[3]);
                    var attr = (rt.attributes && rt.attributes[j]) || {};
                    return label + " · 属性 " + capName(attr.name, "#" + (j + 1)) + (parts[4] ? "（" + parts[4] + "）" : "");
                }
                return label + (parts[2] ? "（" + parts[2] + "）" : "");
            }
            if (parts[0] === "actions") {
                var ai = Number(parts[1]);
                var action = state.model.actions[ai] || {};
                var alabel = "动作 " + capName(action.id, "#" + (ai + 1));
                if (parts[2] === "pushdown") {
                    if (parts[3] === "attributes") return alabel + " · 下推属性";
                    if (parts[3] === "ops") return alabel + " · 下推比较方式";
                    return alabel + " · 下推能力";
                }
                return alabel + (parts[2] ? "（" + parts[2] + "）" : "");
            }
            if (parts[0] === "menu_targets") {
                var ti = Number(parts[1]);
                var target = state.model.menu_targets[ti] || {};
                return "菜单目标 " + capName(target.page, "#" + (ti + 1));
            }
            if (parts[0] === "menu_items") {
                var mi = Number(parts[1]);
                var item = state.model.menu_items[mi] || {};
                var mlabel = "菜单项 " + capName(item.label || item.id, "#" + (mi + 1));
                return mlabel + (parts[2] ? "（" + parts[2] + "）" : "");
            }
            return path;
        }

        function capCountsText() {
            return state.model.actions.length + " 个动作 · "
                + state.model.resource_types.length + " 个资源类型 · "
                + state.model.menu_targets.length + " 个菜单目标 · "
                + state.model.menu_items.length + " 个菜单项";
        }

        function capUpdateStatus() {
            if (!statusEl) return;
            var errors = state.errors || [];
            var pending = state.mode === "json" && state.jsonPending;
            var cls = "ok";
            var label = "校验通过";
            if (pending) {
                cls = "warn";
                label = "正在同步 JSON…";
            } else if (state.jsonError) {
                cls = "error";
                label = state.jsonError.kind === "syntax" ? "JSON 语法错误" : "JSON 结构不符合清单约定";
            } else if (errors.length > 0) {
                cls = "warn";
                if (!state.editable) label = "只读 · " + errors.length + " 处清单校验问题";
                else label = state.mode === "json"
                    ? "已同步到表单 · " + errors.length + " 处清单校验问题"
                    : errors.length + " 处清单校验问题";
            } else if (state.mode === "json") {
                label = state.editable ? "已同步到表单 · 校验通过" : "只读 · 校验通过";
            } else if (!state.editable) {
                label = "只读 · 校验通过";
            }
            statusEl.innerHTML = '<span class="cap-state ' + cls + '">' + capEsc(label) + '</span>'
                + '<span class="cap-counts">' + capEsc(capCountsText()) + '</span>';
            var issuesHtml = "";
            if (state.jsonError) {
                issuesHtml = '<span class="cap-issue cap-issue-static">' + capEsc(capJsonErrorText(state.jsonError)) + '</span>';
            } else if (!pending && errors.length > 0) {
                var limit = Math.min(errors.length, 6);
                for (var i = 0; i < limit; i++) {
                    var err = errors[i];
                    issuesHtml += '<button type="button" class="cap-issue" data-cap-issue-path="' + capEsc(err.path) + '">'
                        + capEsc(capIssueLabel(err.path) + "：" + err.message) + '</button>';
                }
                if (errors.length > limit) {
                    issuesHtml += '<span class="cap-issue-more">另有 ' + (errors.length - limit) + ' 项…</span>';
                }
            }
            if (issuesEl) {
                issuesEl.innerHTML = issuesHtml;
                issuesEl.hidden = issuesHtml === "";
            }
            if (publishBtn) {
                var blocked = !state.editable || !!state.jsonError || pending || errors.length > 0;
                publishBtn.disabled = blocked;
                publishBtn.setAttribute("aria-disabled", blocked ? "true" : "false");
            }
        }

        function capApplyJsonError() {
            if (!jsonErrorEl) return;
            if (state.jsonError) {
                jsonErrorEl.textContent = capJsonErrorText(state.jsonError);
                jsonErrorEl.hidden = false;
                textarea.classList.add("cap-invalid");
                textarea.setAttribute("aria-invalid", "true");
            } else {
                jsonErrorEl.textContent = "";
                jsonErrorEl.hidden = true;
                textarea.classList.remove("cap-invalid");
                textarea.setAttribute("aria-invalid", "false");
            }
        }

        function capErrorMap() {
            var map = {};
            (state.errors || []).forEach(function (err) {
                if (map[err.path]) map[err.path] += "；" + err.message;
                else map[err.path] = err.message;
            });
            return map;
        }

        function capApplyErrors() {
            var map = capErrorMap();
            Array.prototype.forEach.call(formRoot.querySelectorAll("[data-cap-error]"), function (slot) {
                var path = slot.getAttribute("data-cap-error");
                var msg = map[path];
                if (msg) {
                    slot.textContent = msg;
                    slot.hidden = false;
                } else {
                    slot.textContent = "";
                    slot.hidden = true;
                }
            });
            Array.prototype.forEach.call(formRoot.querySelectorAll("[data-cap-path]"), function (input) {
                var path = input.getAttribute("data-cap-path");
                var invalid = !!map[path];
                input.setAttribute("aria-invalid", invalid ? "true" : "false");
                input.classList.toggle("cap-invalid", invalid);
                var shell = input.closest ? input.closest(".select-shell") : null;
                if (shell) shell.classList.toggle("is-invalid", invalid);
            });
            Array.prototype.forEach.call(formRoot.querySelectorAll("[data-path]"), function (node) {
                var path = node.getAttribute("data-path");
                var invalid = !!map[path];
                if (!invalid) {
                    for (var key in map) {
                        if (capHas(map, key) && key.indexOf(path + ".") === 0) {
                            invalid = true;
                            break;
                        }
                    }
                }
                node.classList.toggle("cap-item-invalid", invalid);
            });
        }

        function capOptionsHtml(items, value, placeholder, invalidSuffix) {
            var html = "";
            var found = false;
            var current = value == null ? "" : String(value);
            if (placeholder !== null && placeholder !== undefined) {
                html += '<option value="">' + capEsc(placeholder) + '</option>';
                if (current === "") found = true;
            }
            var seen = {};
            items.forEach(function (item) {
                var val = String(item.value);
                if (capHas(seen, val)) return;
                seen[val] = true;
                if (val === current) found = true;
                html += '<option value="' + capEsc(val) + '"' + (val === current ? ' selected' : '') + '>' + capEsc(item.label) + '</option>';
            });
            if (!found) {
                if (current !== "" || placeholder === null) {
                    var label = current === "" ? "（未设置）" : current + (invalidSuffix || "（未登记）");
                    html += '<option value="' + capEsc(current) + '" selected>' + capEsc(label) + '</option>';
                }
            }
            return html;
        }

        function capInputField(opts) {
            var cls = "field" + (opts.adv ? " cap-adv-field" : "");
            var errId = opts.id + "-err";
            var html = '<div class="' + cls + '"><label for="' + capEsc(opts.id) + '">' + capEsc(opts.label) + '</label><input id="' + capEsc(opts.id)
                + '" type="' + (opts.type || "text") + '" data-cap-path="' + capEsc(opts.path) + '"';
            if (opts.refresh) html += ' data-cap-refresh="' + capEsc(opts.refresh) + '"';
            if (opts.maxlength) html += ' maxlength="' + opts.maxlength + '"';
            if (opts.placeholder) html += ' placeholder="' + capEsc(opts.placeholder) + '"';
            if (opts.step) html += ' step="' + capEsc(opts.step) + '"';
            if (opts.inputmode) html += ' inputmode="' + capEsc(opts.inputmode) + '"';
            if (opts.disabled) html += ' disabled';
            html += ' value="' + capEsc(opts.value) + '" aria-describedby="' + capEsc(errId) + '">'
                + '<p class="cap-error" id="' + capEsc(errId) + '" data-cap-error="' + capEsc(opts.path) + '" hidden></p></div>';
            return html;
        }

        function capSelectField(opts) {
            var cls = "field" + (opts.adv ? " cap-adv-field" : "") + (opts.extraClass ? " " + opts.extraClass : "");
            var errId = opts.id + "-err";
            var html = '<div class="' + cls + '"><label for="' + capEsc(opts.id) + '">' + capEsc(opts.label) + '</label><select id="' + capEsc(opts.id)
                + '" data-cap-path="' + capEsc(opts.path) + '"';
            if (opts.attrs) html += " " + opts.attrs;
            if (opts.disabled) html += " disabled";
            html += ' aria-describedby="' + capEsc(errId) + '">' + opts.options + '</select>'
                + '<p class="cap-error" id="' + capEsc(errId) + '" data-cap-error="' + capEsc(opts.path) + '" hidden></p></div>';
            return html;
        }

        function capResourceOptions() {
            return state.model.resource_types.map(function (rt) {
                return { value: rt.id, label: rt.id || "（未填写标识）" };
            }).filter(function (item) {
                return item.value !== "";
            });
        }

        function capPageOptions() {
            return state.model.menu_targets.map(function (target) {
                return { value: target.page, label: target.page || "（未填写路径）" };
            }).filter(function (item) {
                return item.value !== "";
            });
        }

        function capOrgOptions() {
            return state.organizations.map(function (org) {
                return { value: org.id, label: org.name || org.id };
            });
        }

        function capOrgName(id) {
            if (!id) return "";
            for (var i = 0; i < state.organizations.length; i++) {
                if (state.organizations[i].id === id) return state.organizations[i].name;
            }
            return "";
        }

        function capWouldCycle(item, candidate) {
            var targetId = item.id;
            if (!targetId) return false;
            var current = candidate.parent_id;
            var seen = {};
            var steps = 0;
            while (current !== null && current !== "" && steps <= state.model.menu_items.length + 1) {
                if (current === targetId) return true;
                if (capHas(seen, current)) return false;
                seen[current] = true;
                var parent = null;
                for (var k = 0; k < state.model.menu_items.length; k++) {
                    if (state.model.menu_items[k].id === current) {
                        parent = state.model.menu_items[k];
                        break;
                    }
                }
                if (!parent) return false;
                current = parent.parent_id;
                steps += 1;
            }
            return false;
        }

        function capParentOptions(item) {
            return state.model.menu_items.filter(function (candidate) {
                if (candidate._uid === item._uid) return false;
                if (candidate.id === "") return false;
                if (item.id !== "" && candidate.id === item.id) return false;
                if (capWouldCycle(item, candidate)) return false;
                return true;
            }).map(function (candidate) {
                var label = candidate.label ? candidate.label + " (" + candidate.id + ")" : candidate.id;
                return { value: candidate.id, label: label };
            });
        }

        function capPushdownBadge(action) {
            if (!action.pushdown) return "未声明（列表授权走候选判定）";
            var pd = action.pushdown;
            if (pd.attributes.length === 0 && pd.ops.length === 0) return "已声明（待选择属性与比较方式）";
            return "已声明：" + pd.attributes.length + " 个属性 · " + pd.ops.length + " 种比较方式";
        }

        function capPushdownAttrChecks(model, action, i, editable) {
            var rt = capFirstResource(model, action.resource_type);
            var declared = [];
            if (rt) {
                rt.attributes.forEach(function (attr) {
                    if (attr.name !== "" && declared.indexOf(attr.name) < 0) declared.push(attr.name);
                });
            }
            var chosen = action.pushdown.attributes;
            var names = declared.slice();
            chosen.forEach(function (name) {
                if (names.indexOf(name) < 0) names.push(name);
            });
            if (names.length === 0) {
                return '<span class="hint">请先选择资源类型并登记属性，再勾选下推属性。</span>';
            }
            return names.map(function (name) {
                var isDeclared = declared.indexOf(name) >= 0;
                var checked = chosen.indexOf(name) >= 0;
                return '<label class="check cap-check-item' + (isDeclared ? "" : " cap-check-invalid") + '">'
                    + '<input type="checkbox" data-cap-pushdown-attr="' + capEsc(name) + '" data-cap-action="' + i + '"'
                    + (checked ? " checked" : "") + (editable ? "" : " disabled") + '> <code>' + capEsc(name) + '</code>'
                    + (isDeclared ? "" : '<span class="cap-mini-tag cap-mini-danger">未登记</span>') + '</label>';
            }).join("");
        }

        function capPushdownOpChecks(action, i, editable) {
            var chosen = action.pushdown.ops;
            var ops = CAP_OPS.slice();
            chosen.forEach(function (op) {
                if (ops.indexOf(op) < 0) ops.push(op);
            });
            return ops.map(function (op) {
                var known = CAP_OPS.indexOf(op) >= 0;
                var label = known ? CAP_OP_LABELS[op] : op + "（不支持）";
                return '<label class="check cap-check-item' + (known ? "" : " cap-check-invalid") + '">'
                    + '<input type="checkbox" data-cap-pushdown-op="' + capEsc(op) + '" data-cap-action="' + i + '"'
                    + (chosen.indexOf(op) >= 0 ? " checked" : "") + (editable ? "" : " disabled") + '> ' + capEsc(label) + '</label>';
            }).join("");
        }

        function capRenderResources(model, editable) {
            var html = '<section class="cap-section" data-cap-section="resource_types">';
            html += '<header class="cap-section-head"><div class="cap-section-copy"><h3>资源类型与属性</h3>'
                + '<p class="hint">定义动作作用的对象及其可用字段；字段名与类型必须和应用实际返回的数据一致。</p></div>'
                + '<div class="cap-section-tools"><span class="cap-count" data-cap-count="resource_types"></span>'
                + '<button type="button" class="btn ghost xs cap-adv-toggle" data-cap-adv-toggle="attributes" aria-expanded="false">高级字段</button>';
            if (editable) html += '<button type="button" class="btn secondary sm" data-cap-add="resource_type">＋ 添加资源类型</button>';
            html += '</div></header>';
            html += '<p class="cap-error cap-section-error" data-cap-error="resource_types" hidden></p>';
            if (model.resource_types.length === 0) {
                html += '<div class="cap-empty"><span>尚未登记资源类型。</span>' + (editable ? ' 点击右上角「添加资源类型」开始。' : '') + '</div>';
            }
            model.resource_types.forEach(function (rt, i) {
                html += '<article class="cap-item cap-resource" data-path="resource_types.' + i + '" data-cap-uid="' + capEsc(rt._uid) + '">';
                html += '<header class="cap-resource-head">';
                html += capInputField({
                    id: "cap-rt-" + i + "-id",
                    label: "资源类型标识",
                    value: rt.id,
                    path: "resource_types." + i + ".id",
                    placeholder: "例如 workspace",
                    maxlength: 100,
                    refresh: "resource-id",
                    disabled: !editable
                });
                if (editable) {
                    html += '<button type="button" class="btn ghost xs cap-remove" data-cap-delete="resource_types.' + i + '" aria-label="删除资源类型 ' + capEsc(rt.id || "未填写") + '">删除</button>';
                }
                html += '</header>';
                html += '<div class="cap-subhead"><span>属性 <span class="meta">' + rt.attributes.length + ' 个</span></span>';
                if (editable) {
                    html += '<button type="button" class="btn ghost xs" data-cap-add="attribute" data-cap-rt-index="' + i + '">＋ 添加属性</button>';
                }
                html += '</div>';
                html += '<p class="cap-error" data-cap-error="resource_types.' + i + '.attributes" hidden></p>';
                html += '<div class="cap-attr-list">';
                rt.attributes.forEach(function (attr, j) {
                    var base = "resource_types." + i + ".attributes." + j;
                    html += '<div class="cap-attr-row" data-path="' + base + '">';
                    html += capInputField({
                        id: "cap-rt-" + i + "-at-" + j + "-name",
                        label: "字段名",
                        value: attr.name,
                        path: base + ".name",
                        placeholder: "例如 active_member",
                        maxlength: 100,
                        refresh: "attr-name",
                        disabled: !editable
                    });
                    html += capSelectField({
                        id: "cap-rt-" + i + "-at-" + j + "-type",
                        label: "类型",
                        path: base + ".type",
                        options: capOptionsHtml(CAP_ATTR_TYPES.map(function (type) {
                            return { value: type, label: CAP_TYPE_LABELS[type] };
                        }), attr.type, null, "（不支持）"),
                        disabled: !editable
                    });
                    html += '<label class="check cap-null-check"><input type="checkbox" data-cap-path="' + base + '.nullable"'
                        + (attr.nullable ? " checked" : "") + (editable ? "" : " disabled") + '> 可空</label>';
                    html += capInputField({
                        id: "cap-rt-" + i + "-at-" + j + "-source",
                        label: "来源",
                        value: attr.source,
                        path: base + ".source",
                        placeholder: "state",
                        maxlength: 100,
                        adv: true,
                        disabled: !editable
                    });
                    if (editable) {
                        html += '<button type="button" class="btn ghost xs cap-remove" data-cap-delete="' + base + '" aria-label="删除属性 ' + capEsc(attr.name || "未填写") + '">删除</button>';
                    }
                    html += '</div>';
                });
                html += '</div></article>';
            });
            html += '</section>';
            return html;
        }

        function capRenderActions(model, editable) {
            var html = '<section class="cap-section" data-cap-section="actions">';
            html += '<header class="cap-section-head"><div class="cap-section-copy"><h3>动作</h3>'
                + '<p class="hint">平台按动作做权限判断；每个动作归属一个资源类型，下推能力为可选性能提示。</p></div>'
                + '<div class="cap-section-tools"><span class="cap-count" data-cap-count="actions"></span>';
            if (editable) html += '<button type="button" class="btn secondary sm" data-cap-add="action">＋ 添加动作</button>';
            html += '</div></header>';
            html += '<p class="cap-error cap-section-error" data-cap-error="actions" hidden></p>';
            if (model.actions.length === 0) {
                html += '<div class="cap-empty"><span>尚未登记动作。</span>' + (editable ? ' 点击右上角「添加动作」开始。' : '') + '</div>';
            }
            model.actions.forEach(function (action, i) {
                var base = "actions." + i;
                html += '<article class="cap-item cap-action" data-path="' + base + '" data-cap-uid="' + capEsc(action._uid) + '">';
                html += '<div class="cap-action-main">';
                html += capInputField({
                    id: "cap-act-" + i + "-id",
                    label: "动作标识",
                    value: action.id,
                    path: base + ".id",
                    placeholder: "例如 workspace.read",
                    maxlength: 100,
                    disabled: !editable
                });
                html += capSelectField({
                    id: "cap-act-" + i + "-rt",
                    label: "资源类型",
                    path: base + ".resource_type",
                    options: capOptionsHtml(capResourceOptions(), action.resource_type, "请选择资源类型", "（未登记）"),
                    extraClass: "cap-action-rt",
                    disabled: !editable
                });
                if (editable) {
                    html += '<button type="button" class="btn ghost xs cap-remove" data-cap-delete="' + base + '" aria-label="删除动作 ' + capEsc(action.id || "未填写") + '">删除</button>';
                }
                html += '</div>';
                html += '<details class="cap-pushdown"' + (state.openPushdown[action._uid] ? ' open' : '')
                    + ' data-cap-pushdown="' + i + '" data-cap-uid="' + capEsc(action._uid) + '">';
                html += '<summary><span>高级：下推能力</span><span class="cap-mini-tag cap-push-state">' + capEsc(capPushdownBadge(action)) + '</span></summary>';
                html += '<div class="cap-pushdown-body"><label class="check"><input type="checkbox" data-cap-pushdown-enable="' + i + '"'
                    + (action.pushdown ? " checked" : "") + (editable ? "" : " disabled") + '> 声明下推能力（仅作为列表查询性能提示，可选）</label>';
                if (action.pushdown) {
                    var pd = action.pushdown;
                    html += '<div class="cap-pushdown-panel">';
                    html += '<p class="cap-error" data-cap-error="' + base + '.pushdown" hidden></p>';
                    html += '<div class="cap-check-field"><span class="cap-check-label">应用列表查询可直接执行的属性</span>'
                        + '<div class="cap-check-grid" data-cap-pushdown-attrs="' + i + '">' + capPushdownAttrChecks(model, action, i, editable) + '</div>'
                        + '<p class="cap-error" data-cap-error="' + base + '.pushdown.attributes" hidden></p></div>';
                    html += '<div class="cap-check-field"><span class="cap-check-label">比较方式</span>'
                        + '<div class="cap-check-grid" data-cap-pushdown-ops="' + i + '">' + capPushdownOpChecks(action, i, editable) + '</div>'
                        + '<p class="cap-error" data-cap-error="' + base + '.pushdown.ops" hidden></p></div>';
                    html += '<p class="hint">下推只是性能提示：未声明的条件仍可保存，平台会自动改用候选判定兜底。</p>';
                    html += '</div>';
                }
                html += '</div></details>';
                html += '</article>';
            });
            html += '</section>';
            return html;
        }

        function capRenderTargets(model, editable) {
            var html = '<section class="cap-section" data-cap-section="menu_targets">';
            html += '<header class="cap-section-head"><div class="cap-section-copy"><h3>菜单目标页面</h3>'
                + '<p class="hint">应用内可作为菜单跳转目标的页面路径，例如 /sessions。</p></div>'
                + '<div class="cap-section-tools"><span class="cap-count" data-cap-count="menu_targets"></span>';
            if (editable) html += '<button type="button" class="btn secondary sm" data-cap-add="menu_target">＋ 添加页面</button>';
            html += '</div></header>';
            html += '<div class="cap-target-list">';
            if (model.menu_targets.length === 0) {
                html += '<div class="cap-empty"><span>尚未登记菜单目标页面。</span>' + (editable ? ' 点击右上角「添加页面」开始。' : '') + '</div>';
            }
            model.menu_targets.forEach(function (target, i) {
                var base = "menu_targets." + i;
                html += '<div class="cap-target-row" data-path="' + base + '">';
                html += capInputField({
                    id: "cap-tgt-" + i,
                    label: "页面路径",
                    value: target.page,
                    path: base + ".page",
                    placeholder: "例如 /sessions",
                    maxlength: 250,
                    refresh: "target-page",
                    disabled: !editable
                });
                if (editable) {
                    html += '<button type="button" class="btn ghost xs cap-remove" data-cap-delete="' + base + '" aria-label="删除页面目标 ' + capEsc(target.page || "未填写") + '">删除</button>';
                }
                html += '</div>';
            });
            html += '</div></section>';
            return html;
        }

        function capRenderMenuItems(model, editable) {
            var html = '<section class="cap-section" data-cap-section="menu_items">';
            html += '<header class="cap-section-head"><div class="cap-section-copy"><h3>应用登记菜单项</h3>'
                + '<p class="hint">应用自带的导航项，与集团在菜单管理中新建的菜单项共同组成菜单树。</p></div>'
                + '<div class="cap-section-tools"><span class="cap-count" data-cap-count="menu_items"></span>'
                + '<button type="button" class="btn ghost xs cap-adv-toggle" data-cap-adv-toggle="menu_items" aria-expanded="false">高级字段</button>';
            if (editable) html += '<button type="button" class="btn secondary sm" data-cap-add="menu_item">＋ 添加菜单项</button>';
            html += '</div></header>';
            if (model.menu_items.length === 0) {
                html += '<div class="cap-empty"><span>尚未登记应用菜单项。</span>' + (editable ? ' 点击右上角「添加菜单项」开始。' : '') + '</div>';
            }
            model.menu_items.forEach(function (item, i) {
                var base = "menu_items." + i;
                html += '<article class="cap-item cap-menu-item" data-path="' + base + '" data-cap-uid="' + capEsc(item._uid) + '">';
                html += '<div class="cap-menu-main">';
                html += capInputField({
                    id: "cap-mi-" + i + "-id",
                    label: "菜单项标识",
                    value: item.id,
                    path: base + ".id",
                    placeholder: "例如 steward-sessions",
                    maxlength: 100,
                    refresh: "item-id",
                    disabled: !editable
                });
                html += capInputField({
                    id: "cap-mi-" + i + "-label",
                    label: "名称",
                    value: item.label,
                    path: base + ".label",
                    placeholder: "例如 会话与工作区",
                    maxlength: 100,
                    disabled: !editable
                });
                html += capSelectField({
                    id: "cap-mi-" + i + "-page",
                    label: "页面目标",
                    path: base + ".page",
                    options: capOptionsHtml(capPageOptions(), item.page, "请选择页面目标", "（未登记）"),
                    disabled: !editable
                });
                html += capSelectField({
                    id: "cap-mi-" + i + "-parent",
                    label: "上级菜单项",
                    path: base + ".parent_id",
                    options: capOptionsHtml(capParentOptions(item), item.parent_id || "", "无上级（顶层）", "（无效引用）"),
                    extraClass: "cap-parent-field",
                    disabled: !editable
                });
                if (editable) {
                    html += '<button type="button" class="btn ghost xs cap-remove" data-cap-delete="' + base + '" aria-label="删除菜单项 ' + capEsc(item.label || item.id || "未填写") + '">删除</button>';
                }
                html += '</div>';
                var tags = [];
                if (item.visible_to === "organization") {
                    var orgName = capOrgName(item.organization_id);
                    tags.push(orgName ? "机构可见：" + orgName : "机构可见");
                } else if (item.visible_to !== "all") {
                    tags.push("可见范围：" + item.visible_to);
                }
                if (String(item.position) !== "0" && String(item.position) !== "") tags.push("顺序 " + item.position);
                if (tags.length) {
                    html += '<div class="cap-item-tags">' + tags.map(function (tag) {
                        return '<span class="cap-mini-tag">' + capEsc(tag) + '</span>';
                    }).join("") + '</div>';
                }
                html += '<div class="cap-menu-adv">';
                html += capInputField({
                    id: "cap-mi-" + i + "-pos",
                    label: "顺序",
                    value: String(item.position),
                    path: base + ".position",
                    type: "number",
                    step: "1",
                    inputmode: "numeric",
                    adv: true,
                    disabled: !editable
                });
                html += capSelectField({
                    id: "cap-mi-" + i + "-vis",
                    label: "可见范围",
                    path: base + ".visible_to",
                    options: capOptionsHtml([
                        { value: "all", label: "全部人员" },
                        { value: "organization", label: "指定机构" }
                    ], item.visible_to, null, "（不支持）"),
                    adv: true,
                    disabled: !editable
                });
                if (item.visible_to === "organization") {
                    html += capSelectField({
                        id: "cap-mi-" + i + "-org",
                        label: "机构",
                        path: base + ".organization_id",
                        options: capOptionsHtml(capOrgOptions(), item.organization_id || "", "请选择机构", "（未登记机构）"),
                        adv: true,
                        disabled: !editable
                    });
                }
                html += '</div></article>';
            });
            html += '</section>';
            return html;
        }

        function capRenderForm() {
            teardownSelects(formRoot);
            var editable = state.editable;
            var html = capRenderResources(state.model, editable)
                + capRenderActions(state.model, editable)
                + capRenderTargets(state.model, editable)
                + capRenderMenuItems(state.model, editable);
            formRoot.innerHTML = html;
            enhanceSelects(formRoot);
            Array.prototype.forEach.call(formRoot.querySelectorAll("details.cap-pushdown"), function (details) {
                details.addEventListener("toggle", function () {
                    var uid = details.getAttribute("data-cap-uid");
                    if (!uid) return;
                    if (details.open) state.openPushdown[uid] = true;
                    else delete state.openPushdown[uid];
                });
            });
            capApplyErrors();
            capUpdateCounts();
            capUpdateAdvUI();
            capRefreshPushdownSummaries();
        }

        function capTotalAttrs() {
            var n = 0;
            state.model.resource_types.forEach(function (rt) { n += rt.attributes.length; });
            return n;
        }

        function capUpdateCounts() {
            var texts = {
                resource_types: state.model.resource_types.length + " 个资源类型 · " + capTotalAttrs() + " 个属性",
                actions: state.model.actions.length + " 个动作",
                menu_targets: state.model.menu_targets.length + " 个页面",
                menu_items: state.model.menu_items.length + " 个菜单项"
            };
            Array.prototype.forEach.call(formRoot.querySelectorAll("[data-cap-count]"), function (el) {
                var key = el.getAttribute("data-cap-count");
                if (texts[key] !== undefined) el.textContent = texts[key];
            });
        }

        function capAdvCount(key) {
            var count = 0;
            if (key === "attributes") {
                state.model.resource_types.forEach(function (rt) {
                    rt.attributes.forEach(function (attr) {
                        if (attr.source !== "state") count += 1;
                    });
                });
            } else if (key === "menu_items") {
                state.model.menu_items.forEach(function (item) {
                    if (item.visible_to !== "all" || (item.organization_id !== null && item.organization_id !== "") || (String(item.position) !== "0" && String(item.position) !== "")) {
                        count += 1;
                    }
                });
            }
            return count;
        }

        function capUpdateAdvUI() {
            ["attributes", "menu_items"].forEach(function (key) {
                var section = formRoot.querySelector('[data-cap-section="' + (key === "attributes" ? "resource_types" : "menu_items") + '"]');
                if (!section) return;
                var open = !!state.adv[key];
                section.classList.toggle("adv-on", open);
                var btn = section.querySelector("[data-cap-adv-toggle]");
                if (btn) {
                    var count = capAdvCount(key);
                    btn.setAttribute("aria-expanded", open ? "true" : "false");
                    btn.textContent = (open ? "收起高级字段" : "高级字段") + (count > 0 ? " (" + count + ")" : "");
                }
            });
        }

        function capRefreshPushdownSummaries() {
            Array.prototype.forEach.call(formRoot.querySelectorAll(".cap-action"), function (card) {
                var path = card.getAttribute("data-path") || "";
                var idx = Number(path.split(".")[1]);
                var action = state.model.actions[idx];
                if (!action) return;
                var badgeEl = card.querySelector(".cap-push-state");
                if (badgeEl) badgeEl.textContent = capPushdownBadge(action);
            });
        }

        function capShowBanner(text, refs) {
            if (!banner) return;
            banner.innerHTML = "";
            var copy = document.createElement("span");
            copy.className = "cap-banner-text";
            copy.textContent = text;
            banner.appendChild(copy);
            (refs || []).forEach(function (ref) {
                var btn = document.createElement("button");
                btn.type = "button";
                btn.className = "cap-banner-link";
                btn.setAttribute("data-cap-jump-path", ref.path);
                if (ref.pushdown) btn.setAttribute("data-cap-open-pushdown", "1");
                btn.textContent = "定位：" + ref.label;
                banner.appendChild(btn);
            });
            var close = document.createElement("button");
            close.type = "button";
            close.className = "cap-banner-close";
            close.setAttribute("data-cap-banner-close", "");
            close.setAttribute("aria-label", "关闭提示");
            close.textContent = "×";
            banner.appendChild(close);
            banner.hidden = false;
        }

        function capHideBanner() {
            if (!banner) return;
            banner.hidden = true;
            banner.innerHTML = "";
        }

        function capAfterFormEdit() {
            capRecompute();
            if (state.mode === "form") {
                textarea.value = capPretty(state.model);
                capApplyErrors();
            }
            capUpdateCounts();
            capRefreshPushdownSummaries();
            capUpdateAdvUI();
            capUpdateStatus();
        }

        function capRerender() {
            capRecompute();
            if (state.mode === "form") textarea.value = capPretty(state.model);
            capRenderForm();
            capUpdateStatus();
        }

        function capReplaceSelect(select, html, value) {
            select.innerHTML = html;
            select.value = value;
            if (select.__triadSelect) refreshSelect(select.__triadSelect);
        }

        function capRefreshActionResourceSelects() {
            state.model.actions.forEach(function (action, i) {
                var select = formRoot.querySelector('select[data-cap-path="actions.' + i + '.resource_type"]');
                if (!select) return;
                capReplaceSelect(select, capOptionsHtml(capResourceOptions(), action.resource_type, "请选择资源类型", "（未登记）"), action.resource_type);
            });
        }

        function capRefreshPushdownAttrLists() {
            Array.prototype.forEach.call(formRoot.querySelectorAll("[data-cap-pushdown-attrs]"), function (container) {
                var i = Number(container.getAttribute("data-cap-pushdown-attrs"));
                var action = state.model.actions[i];
                if (!action || !action.pushdown) return;
                container.innerHTML = capPushdownAttrChecks(state.model, action, i, state.editable);
            });
        }

        function capRefreshMenuItemPageSelects() {
            state.model.menu_items.forEach(function (item, i) {
                var select = formRoot.querySelector('select[data-cap-path="menu_items.' + i + '.page"]');
                if (!select) return;
                capReplaceSelect(select, capOptionsHtml(capPageOptions(), item.page, "请选择页面目标", "（未登记）"), item.page);
            });
        }

        function capRefreshMenuItemParentSelects() {
            state.model.menu_items.forEach(function (item, i) {
                var select = formRoot.querySelector('select[data-cap-path="menu_items.' + i + '.parent_id"]');
                if (!select) return;
                var value = item.parent_id || "";
                capReplaceSelect(select, capOptionsHtml(capParentOptions(item), value, "无上级（顶层）", "（无效引用）"), value);
            });
        }

        function capPropagateRename(refresh, path, prev, next) {
            if (refresh === "resource-id") {
                state.model.actions.forEach(function (action) {
                    if (action.resource_type === prev) action.resource_type = next;
                });
            } else if (refresh === "attr-name") {
                var rtIndex = Number(path.split(".")[1]);
                var rt = state.model.resource_types[rtIndex];
                if (rt) {
                    state.model.actions.forEach(function (action) {
                        if (action.pushdown && action.resource_type === rt.id) {
                            action.pushdown.attributes = action.pushdown.attributes.map(function (name) {
                                return name === prev ? next : name;
                            });
                        }
                    });
                }
            } else if (refresh === "target-page") {
                state.model.menu_items.forEach(function (item) {
                    if (item.page === prev) item.page = next;
                });
            } else if (refresh === "item-id") {
                state.model.menu_items.forEach(function (item) {
                    if (item.parent_id === prev) item.parent_id = next;
                });
            }
        }

        function capOnTextInput(target, path) {
            capHideBanner();
            var oldValue = capGetPath(state.model, path);
            var newValue = target.value;
            capSetPath(state.model, path, newValue);
            var refresh = target.getAttribute("data-cap-refresh");
            if (refresh) {
                var prev = target.__capLastValue;
                if (prev === undefined) prev = oldValue;
                if (newValue !== "" && typeof prev === "string" && prev !== "" && prev !== newValue) {
                    capPropagateRename(refresh, path, prev, newValue);
                }
                if (newValue !== "") target.__capLastValue = newValue;
                if (refresh === "resource-id") capRefreshActionResourceSelects();
                else if (refresh === "attr-name") capRefreshPushdownAttrLists();
                else if (refresh === "target-page") capRefreshMenuItemPageSelects();
                else if (refresh === "item-id") capRefreshMenuItemParentSelects();
            }
            capAfterFormEdit();
        }

        function capOnSelectChange(target, path) {
            capHideBanner();
            var value = target.value;
            var actionMatch = path.match(/^actions\.(\d+)\.resource_type$/);
            if (actionMatch) {
                var ai = Number(actionMatch[1]);
                var action = state.model.actions[ai];
                if (!action) return;
                action.resource_type = value;
                if (action.pushdown) {
                    var rt = capFirstResource(state.model, value);
                    var names = rt ? rt.attributes.map(function (attr) { return attr.name; }) : [];
                    var before = action.pushdown.attributes.length;
                    var kept = action.pushdown.attributes.filter(function (name) {
                        return names.indexOf(name) >= 0;
                    });
                    action.pushdown.attributes = kept;
                    var removed = before - kept.length;
                    if (removed > 0) {
                        capShowBanner("已切换资源类型，并清空 " + removed + " 个不兼容的下推属性勾选。", []);
                    }
                }
                capRerender();
                capFocusPathQuiet(path);
                return;
            }
            if (/^menu_items\.\d+\.visible_to$/.test(path)) {
                capSetPath(state.model, path, value);
                var mi = Number(path.split(".")[1]);
                var item = state.model.menu_items[mi];
                if (item && value !== "organization") item.organization_id = null;
                capRerender();
                capFocusPathQuiet(path);
                return;
            }
            if (/^menu_items\.\d+\.parent_id$/.test(path)) {
                capSetPath(state.model, path, value === "" ? null : value);
                capRefreshMenuItemParentSelects();
                capAfterFormEdit();
                return;
            }
            if (/^menu_items\.\d+\.organization_id$/.test(path)) {
                capSetPath(state.model, path, value === "" ? null : value);
                capAfterFormEdit();
                return;
            }
            capSetPath(state.model, path, value);
            capAfterFormEdit();
        }

        function capOnPushdownEnable(target) {
            var i = Number(target.getAttribute("data-cap-pushdown-enable"));
            var action = state.model.actions[i];
            if (!action) return;
            capHideBanner();
            if (target.checked) {
                action.pushdown = { attributes: [], ops: [] };
                state.openPushdown[action._uid] = true;
                capRerender();
                var first = formRoot.querySelector('[data-cap-pushdown-attrs="' + i + '"] input');
                if (first) first.focus();
            } else {
                action.pushdown = null;
                delete state.openPushdown[action._uid];
                capRerender();
                capFocusQuietSelector('[data-cap-pushdown-enable="' + i + '"]');
            }
        }

        function capOnPushdownToggle(target, key, attr) {
            var i = Number(target.getAttribute("data-cap-action"));
            var action = state.model.actions[i];
            if (!action || !action.pushdown) return;
            capHideBanner();
            var name = target.getAttribute(attr);
            var list = action.pushdown[key];
            if (target.checked) {
                if (list.indexOf(name) < 0) list.push(name);
            } else {
                action.pushdown[key] = list.filter(function (value) { return value !== name; });
            }
            capAfterFormEdit();
        }

        function capFocusPathQuiet(path) {
            var field = formRoot.querySelector('[data-cap-path="' + path + '"]');
            if (!field) return;
            try {
                if (field.tagName === "SELECT" && field.__triadSelect) field.__triadSelect.trigger.focus();
                else if (field.type === "checkbox" || field.focus) field.focus();
            } catch (_) {
                /* element may be replaced during re-render */
            }
        }

        function capFocusQuietSelector(selector) {
            var field = formRoot.querySelector(selector);
            if (!field) return;
            try {
                field.focus();
            } catch (_) {
                /* ignore detach */
            }
        }

        function capJumpPath(path) {
            if (state.mode === "json") {
                if (state.jsonError) {
                    if (textarea) textarea.focus();
                    return;
                }
                capSwitchMode("form");
            }
            if (/^actions\.\d+\.pushdown/.test(path)) {
                var ai = Number(path.split(".")[1]);
                var action = state.model.actions[ai];
                if (action && action.pushdown && !state.openPushdown[action._uid]) {
                    state.openPushdown[action._uid] = true;
                    capRenderForm();
                }
            }
            if (/^resource_types\.\d+\.attributes\.\d+\.source$/.test(path)) {
                state.adv.attributes = true;
                capUpdateAdvUI();
            }
            if (/^menu_items\.\d+\.(position|visible_to|organization_id)$/.test(path)) {
                state.adv.menu_items = true;
                capUpdateAdvUI();
            }
            var target = formRoot.querySelector('[data-cap-path="' + path + '"]');
            if (!target) {
                var parts = path.split(".");
                for (var len = parts.length - 1; len >= 1; len--) {
                    var prefix = parts.slice(0, len).join(".");
                    var node = formRoot.querySelector('[data-path="' + prefix + '"]');
                    if (node) {
                        target = node;
                        break;
                    }
                }
            }
            if (!target) {
                var section = formRoot.querySelector('[data-cap-section="' + path.split(".")[0] + '"]');
                if (section) target = section;
            }
            if (!target) return;
            var highlight = target.closest(".cap-item, .cap-attr-row, .cap-target-row, .cap-section-head, .cap-section") || target;
            if (target.scrollIntoView) {
                var reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
                try {
                    target.scrollIntoView({ block: "center", behavior: reduce ? "auto" : "smooth" });
                } catch (_) {
                    target.scrollIntoView();
                }
            }
            var focusEl = null;
            if (target.tagName === "INPUT" || target.tagName === "TEXTAREA") focusEl = target;
            else if (target.tagName === "SELECT") focusEl = target.__triadSelect ? target.__triadSelect.trigger : target;
            else {
                focusEl = target.querySelector('input:not([type="checkbox"]):not([disabled]), select:not([disabled]), .select-trigger:not([disabled])');
                if (!focusEl) focusEl = target.querySelector("input:not([disabled]), button:not([disabled])");
            }
            if (focusEl && focusEl.focus) {
                try { focusEl.focus(); } catch (_) { /* ignore */ }
            }
            highlight.classList.add("cap-flash");
            window.setTimeout(function () {
                highlight.classList.remove("cap-flash");
            }, 1500);
        }

        function capAdd(kind, rtIndex) {
            var model = state.model;
            var focusPath = "";
            capHideBanner();
            if (kind === "resource_type") {
                model.resource_types.push(capEmptyResource());
                focusPath = "resource_types." + (model.resource_types.length - 1) + ".id";
            } else if (kind === "attribute") {
                var rt = model.resource_types[rtIndex];
                if (!rt) return;
                rt.attributes.push(capEmptyAttribute());
                focusPath = "resource_types." + rtIndex + ".attributes." + (rt.attributes.length - 1) + ".name";
            } else if (kind === "action") {
                model.actions.push(capEmptyAction());
                focusPath = "actions." + (model.actions.length - 1) + ".id";
            } else if (kind === "menu_target") {
                model.menu_targets.push(capEmptyTarget());
                focusPath = "menu_targets." + (model.menu_targets.length - 1) + ".page";
            } else if (kind === "menu_item") {
                model.menu_items.push(capEmptyItem());
                focusPath = "menu_items." + (model.menu_items.length - 1) + ".id";
            } else {
                return;
            }
            capRerender();
            if (focusPath) capJumpPath(focusPath);
        }

        function capDelete(path) {
            var parts = path.split(".");
            var section = parts[0];
            capHideBanner();
            if (section === "resource_types") {
                var i = Number(parts[1]);
                var rt = state.model.resource_types[i];
                if (!rt) return;
                if (parts.length === 2) {
                    var rtRefs = [];
                    state.model.actions.forEach(function (action, ai) {
                        if (rt.id !== "" && action.resource_type === rt.id) {
                            rtRefs.push({ label: action.id || ("动作 #" + (ai + 1)), path: "actions." + ai });
                        }
                    });
                    if (rtRefs.length > 0) {
                        capShowBanner("无法删除资源类型 " + (rt.id || "（未填写标识）") + "：仍被以下动作引用，请先修改引用方的资源类型。", rtRefs);
                        return;
                    }
                    state.model.resource_types.splice(i, 1);
                } else if (parts[2] === "attributes") {
                    var j = Number(parts[3]);
                    var attr = rt.attributes[j];
                    if (!attr) return;
                    var attrRefs = [];
                    state.model.actions.forEach(function (action, ai) {
                        if (rt.id !== "" && attr.name !== "" && action.resource_type === rt.id && action.pushdown && action.pushdown.attributes.indexOf(attr.name) >= 0) {
                            attrRefs.push({
                                label: (action.id || ("动作 #" + (ai + 1))) + " 的下推能力",
                                path: "actions." + ai + ".pushdown",
                                pushdown: true
                            });
                        }
                    });
                    if (attrRefs.length > 0) {
                        capShowBanner("无法删除属性 " + (attr.name || "（未填写名称）") + "：仍被以下动作的下推能力引用，请先取消勾选。", attrRefs);
                        return;
                    }
                    rt.attributes.splice(j, 1);
                } else {
                    return;
                }
            } else if (section === "actions") {
                var ai = Number(parts[1]);
                if (!state.model.actions[ai]) return;
                state.model.actions.splice(ai, 1);
            } else if (section === "menu_targets") {
                var ti = Number(parts[1]);
                var target = state.model.menu_targets[ti];
                if (!target) return;
                var targetRefs = [];
                state.model.menu_items.forEach(function (item, ii) {
                    if (target.page !== "" && item.page === target.page) {
                        targetRefs.push({ label: item.label || item.id || ("菜单项 #" + (ii + 1)), path: "menu_items." + ii });
                    }
                });
                if (targetRefs.length > 0) {
                    capShowBanner("无法删除菜单目标页面 " + (target.page || "（未填写路径）") + "：仍被以下菜单项引用，请先修改这些菜单项的页面目标。", targetRefs);
                    return;
                }
                state.model.menu_targets.splice(ti, 1);
            } else if (section === "menu_items") {
                var mi = Number(parts[1]);
                var item = state.model.menu_items[mi];
                if (!item) return;
                var itemRefs = [];
                state.model.menu_items.forEach(function (candidate, ci) {
                    if (ci !== mi && item.id !== "" && candidate.parent_id === item.id) {
                        itemRefs.push({ label: candidate.label || candidate.id || ("菜单项 #" + (ci + 1)), path: "menu_items." + ci });
                    }
                });
                if (itemRefs.length > 0) {
                    capShowBanner("无法删除菜单项 " + (item.label || item.id || "（未填写名称）") + "：仍被以下菜单项设为上级，请先调整它们的上级菜单项。", itemRefs);
                    return;
                }
                state.model.menu_items.splice(mi, 1);
            } else {
                return;
            }
            capRerender();
        }

        function capSetModeUI() {
            var isForm = state.mode === "form";
            panelForm.hidden = !isForm;
            panelJson.hidden = isForm;
            if (formTab) {
                formTab.setAttribute("aria-selected", isForm ? "true" : "false");
                formTab.tabIndex = isForm ? 0 : -1;
            }
            if (jsonTab) {
                jsonTab.setAttribute("aria-selected", isForm ? "false" : "true");
                jsonTab.tabIndex = isForm ? -1 : 0;
            }
            editor.setAttribute("data-cap-current-mode", state.mode);
            if (modeInput) modeInput.value = state.mode;
        }

        function capParseJsonNow() {
            if (state.jsonTimer) {
                window.clearTimeout(state.jsonTimer);
                state.jsonTimer = null;
            }
            state.jsonPending = false;
            var parsed = capParseText(textarea.value);
            if (!parsed.ok) {
                state.jsonError = parsed.error;
            } else {
                state.jsonError = null;
                state.model = capModelFromRaw(parsed.raw);
                state.openPushdown = {};
                state.formNeedsRender = true;
                capRecompute();
            }
            capApplyJsonError();
            if (state.mode === "form") capApplyErrors();
            capUpdateStatus();
        }

        function capSwitchMode(mode) {
            if (mode === state.mode) return;
            if (mode === "form") {
                if (state.mode === "json") {
                    capParseJsonNow();
                    if (state.jsonError) {
                        capShowBanner("JSON 还有错误，修正后才能切回表单。", []);
                        if (textarea) textarea.focus();
                        return;
                    }
                }
                state.mode = "form";
                capSetModeUI();
                if (state.formNeedsRender) {
                    capRenderForm();
                    state.formNeedsRender = false;
                }
                capApplyErrors();
                capUpdateStatus();
            } else {
                if (state.mode === "form") {
                    textarea.value = capPretty(state.model);
                    state.jsonError = null;
                    state.jsonPending = false;
                    if (state.jsonTimer) {
                        window.clearTimeout(state.jsonTimer);
                        state.jsonTimer = null;
                    }
                    capApplyJsonError();
                }
                state.mode = "json";
                capSetModeUI();
                capUpdateStatus();
            }
        }

        formRoot.addEventListener("focusin", function (event) {
            var target = event.target;
            if (target && target.getAttribute && target.getAttribute("data-cap-refresh")) {
                target.__capLastValue = target.value;
            }
        });

        formRoot.addEventListener("input", function (event) {
            var target = event.target;
            if (!target || !target.getAttribute || !state.editable) return;
            if (target.tagName === "SELECT" || target.type === "checkbox" || target.type === "radio") return;
            var path = target.getAttribute("data-cap-path");
            if (!path) return;
            capOnTextInput(target, path);
        });

        formRoot.addEventListener("change", function (event) {
            var target = event.target;
            if (!target || !target.getAttribute || !state.editable) return;
            if (target.hasAttribute("data-cap-pushdown-enable")) {
                capOnPushdownEnable(target);
                return;
            }
            if (target.hasAttribute("data-cap-pushdown-attr")) {
                capOnPushdownToggle(target, "attributes", "data-cap-pushdown-attr");
                return;
            }
            if (target.hasAttribute("data-cap-pushdown-op")) {
                capOnPushdownToggle(target, "ops", "data-cap-pushdown-op");
                return;
            }
            var path = target.getAttribute("data-cap-path");
            if (!path) return;
            if (target.tagName === "SELECT") {
                capOnSelectChange(target, path);
            } else if (target.type === "checkbox") {
                capHideBanner();
                capSetPath(state.model, path, !!target.checked);
                capAfterFormEdit();
            }
        });

        formRoot.addEventListener("click", function (event) {
            var advBtn = event.target.closest("[data-cap-adv-toggle]");
            if (advBtn) {
                event.preventDefault();
                var key = advBtn.getAttribute("data-cap-adv-toggle");
                state.adv[key] = !state.adv[key];
                capUpdateAdvUI();
                return;
            }
            if (!state.editable) return;
            var addBtn = event.target.closest("[data-cap-add]");
            if (addBtn) {
                event.preventDefault();
                capAdd(addBtn.getAttribute("data-cap-add"), Number(addBtn.getAttribute("data-cap-rt-index") || "-1"));
                return;
            }
            var delBtn = event.target.closest("[data-cap-delete]");
            if (delBtn) {
                event.preventDefault();
                capDelete(delBtn.getAttribute("data-cap-delete"));
            }
        });

        if (banner) {
            banner.addEventListener("click", function (event) {
                var close = event.target.closest("[data-cap-banner-close]");
                if (close) {
                    capHideBanner();
                    return;
                }
                var jump = event.target.closest("[data-cap-jump-path]");
                if (!jump) return;
                event.preventDefault();
                var path = jump.getAttribute("data-cap-jump-path");
                if (jump.hasAttribute("data-cap-open-pushdown")) {
                    var m = path.match(/^actions\.(\d+)/);
                    if (m) {
                        var action = state.model.actions[Number(m[1])];
                        if (action && action.pushdown) state.openPushdown[action._uid] = true;
                    }
                    if (state.mode === "form") {
                        capRenderForm();
                    } else if (state.mode === "json" && !state.jsonError) {
                        capSwitchMode("form");
                    }
                }
                capJumpPath(path);
            });
        }

        if (issuesEl) {
            issuesEl.addEventListener("click", function (event) {
                var btn = event.target.closest("[data-cap-issue-path]");
                if (!btn) return;
                event.preventDefault();
                capJumpPath(btn.getAttribute("data-cap-issue-path"));
            });
        }

        Array.prototype.forEach.call(editor.querySelectorAll("[data-cap-mode]"), function (tab) {
            tab.addEventListener("click", function () {
                capSwitchMode(tab.getAttribute("data-cap-mode"));
            });
            tab.addEventListener("keydown", function (event) {
                if (event.key === "ArrowRight" || event.key === "ArrowLeft") {
                    event.preventDefault();
                    var next = tab.getAttribute("data-cap-mode") === "form" ? "json" : "form";
                    var nextBtn = editor.querySelector('[data-cap-mode="' + next + '"]');
                    capSwitchMode(next);
                    if (nextBtn && state.mode === next) nextBtn.focus();
                }
            });
        });

        textarea.addEventListener("input", function () {
            if (!state.editable || state.mode !== "json") return;
            state.jsonPending = true;
            if (state.jsonTimer) window.clearTimeout(state.jsonTimer);
            state.jsonTimer = window.setTimeout(function () {
                state.jsonTimer = null;
                capParseJsonNow();
            }, 250);
            capUpdateStatus();
        });

        form.addEventListener("submit", function (event) {
            if (!state.editable) {
                event.preventDefault();
                return;
            }
            if (state.mode === "json") {
                capParseJsonNow();
            } else {
                capRecompute();
                textarea.value = capPretty(state.model);
            }
            if (state.jsonError) {
                event.preventDefault();
                capApplyJsonError();
                capUpdateStatus();
                capShowBanner(capJsonErrorText(state.jsonError) + " 请修正后再发布。", []);
                if (textarea) textarea.focus();
                return;
            }
            if (state.errors.length > 0) {
                event.preventDefault();
                if (state.mode === "form") capApplyErrors();
                capUpdateStatus();
                capShowBanner("还有 " + state.errors.length + " 处问题，修正后再发布。", []);
                if (state.mode === "form") capJumpPath(state.errors[0].path);
                return;
            }
            capHideBanner();
        });

        var parsedInit = capParseText(textarea.value);
        if (parsedInit.ok) {
            state.model = capModelFromRaw(parsedInit.raw);
            state.jsonError = null;
            if (state.mode === "form") textarea.value = capPretty(state.model);
        } else {
            state.jsonError = parsedInit.error;
            state.mode = "json";
        }
        capRecompute();
        capSetModeUI();
        capRenderForm();
        state.formNeedsRender = false;
        capApplyJsonError();
        capUpdateStatus();
    }

    function setupCapabilityEditors() {
        Array.prototype.forEach.call(document.querySelectorAll("[data-cap-editor]"), setupCapabilityEditor);
    }

    function init() {
        Array.prototype.forEach.call(document.querySelectorAll("[data-otp]"), setupOtp);
        enhanceSelects();
        setupSelectDismiss();
        enhanceDialogs();
        setupActionFilters();
        setupCapabilityEditors();
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", init);
    } else {
        init();
    }
})();
