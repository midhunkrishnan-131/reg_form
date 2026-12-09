/* form.js - step navigation and error presentation.
 *
 * This file is a CONVENIENCE LAYER. Everything it enforces is enforced again
 * in validation.py, which is the copy that counts. If this file fails to load,
 * is blocked, or is deleted in DevTools, the form still works: all three steps
 * become visible, native HTML validation still runs, and the server still
 * rejects bad data.
 */
(function () {
  "use strict";

  var form = document.getElementById("registration");
  if (!form) return;

  var steps = Array.prototype.slice.call(form.querySelectorAll(".step"));
  var indicator = document.getElementById("step-indicator");
  var current = 1;

  function show(step) {
    current = step;
    steps.forEach(function (s) {
      s.hidden = Number(s.dataset.step) !== step;
    });
    if (indicator) {
      Array.prototype.forEach.call(indicator.children, function (li) {
        li.classList.toggle("active", Number(li.dataset.step) === step);
      });
    }
    var heading = form.querySelector('.step[data-step="' + step + '"] h2');
    if (heading) {
      heading.setAttribute("tabindex", "-1");
      heading.focus();
    }
  }

  function fieldsIn(step) {
    return Array.prototype.slice.call(
      form.querySelectorAll('.step[data-step="' + step + '"] input, ' +
                            '.step[data-step="' + step + '"] textarea, ' +
                            '.step[data-step="' + step + '"] select')
    );
  }

  /* Show a message using the same markup the server produces, so the two
   * paths are visually and semantically identical. */
  function setError(field, message) {
    var id = field.id + "-error";
    var box = document.getElementById(id);
    var container = field.closest(".field") || field.parentNode;
    if (!box) {
      box = document.createElement("p");
      box.className = "error-text";
      box.id = id;
      container.appendChild(box);
    }
    box.textContent = "\u26A0 Error: " + message;
    field.setAttribute("aria-invalid", "true");
    var described = (field.getAttribute("aria-describedby") || "").split(/\s+/).filter(Boolean);
    if (described.indexOf(id) === -1) {
      described.push(id);
      field.setAttribute("aria-describedby", described.join(" "));
    }
  }

  function clearError(field) {
    var box = document.getElementById(field.id + "-error");
    if (box) box.remove();
    field.removeAttribute("aria-invalid");
  }

  /* Prefer the `title` text over the browser's generic "Please match the
   * requested format", which tells the user nothing about what the format is. */
  function messageFor(field) {
    if (field.validity.patternMismatch && field.title) return field.title;
    if (field.validity.tooShort && field.minLength > 0) {
      return "Enter at least " + field.minLength + " characters.";
    }
    if (field.validity.rangeUnderflow) return "Enter " + field.min + " or more.";
    if (field.validity.rangeOverflow) return "Enter " + field.max + " or less.";
    return field.validationMessage;
  }

  function validateStep(step) {
    var invalid = null;
    fieldsIn(step).forEach(function (field) {
      if (!field.name || field.type === "hidden") return;
      clearError(field);
      if (!field.checkValidity()) {
        setError(field, messageFor(field));
        if (!invalid) invalid = field;
      }
    });

    /* "At least one checkbox" has no native equivalent - `required` on a
     * checkbox means that exact box must be ticked. So it is done by hand. */
    if (step === 3) {
      var boxes = form.querySelectorAll('input[name="interests"]');
      var any = Array.prototype.some.call(boxes, function (b) { return b.checked; });
      var group = boxes.length ? boxes[0].closest("fieldset") : null;
      var box = document.getElementById("interests-error");
      if (!any && group) {
        if (!box) {
          box = document.createElement("p");
          box.className = "error-text";
          box.id = "interests-error";
          group.appendChild(box);
        }
        box.textContent = "\u26A0 Error: Choose at least one interest.";
        group.setAttribute("aria-invalid", "true");
        if (!invalid) invalid = boxes[0];
      } else if (box) {
        box.remove();
        if (group) group.removeAttribute("aria-invalid");
      }
    }

    if (invalid) {
      /* Requirement: move focus to the FIRST invalid field, not just scroll
       * to it. Scrolling leaves keyboard focus stranded wherever it was, and
       * a screen reader announces nothing at all. */
      invalid.focus();
      if (invalid.scrollIntoView) invalid.scrollIntoView({ block: "center" });
      return false;
    }
    return true;
  }

  form.addEventListener("click", function (e) {
    var btn = e.target.closest("button[data-goto]");
    if (!btn) return;
    var target = Number(btn.dataset.goto);
    if (target > current && !validateStep(current)) return;  // never advance past errors
    show(target);
  });

  form.addEventListener("submit", function (e) {
    for (var step = 1; step <= steps.length; step++) {
      if (!validateStep(step)) {
        e.preventDefault();
        show(step);
        validateStep(step);   // re-run so focus lands after the step is visible
        return;
      }
    }
    /* No preventDefault on success: the form does a normal POST, so it works
     * identically whether or not this handler ever ran. */
  });

  /* Clear a field's error as soon as it becomes valid again. */
  form.addEventListener("input", function (e) {
    var field = e.target;
    if (field.name && field.checkValidity && field.checkValidity()) clearError(field);
  });

  show(1);

  /* After a server-side rejection, reveal the step holding the first invalid
   * field and send focus to the error summary. */
  var summary = document.getElementById("error-summary");
  if (window.__focusField) {
    var el = document.getElementById(window.__focusField) ||
             form.querySelector('[name="' + window.__focusField + '"]');
    if (el) {
      var section = el.closest(".step");
      if (section) show(Number(section.dataset.step));
    }
  }
  if (summary) summary.focus();
})();
