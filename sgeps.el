;;; sgeps.el --- emacs interface to sgeps

;; Adapted from pwsafe.el

;; Copyright (C) 2006-2009 by Stefan Reichoer <stefan@xsteve.at>
;; Copyright (C) 2010 by Ben Voui <intrigeri@boum.org>

;; pwsafe.el author: Stefan Reichoer, <stefan@xsteve.at>

;; Author: Ben Voui, <intrigeri@boum.org>

;; sgeps.el is free software; you can redistribute it and/or modify
;; it under the terms of the GNU General Public License as published by
;; the Free Software Foundation; either version 2, or (at your option)
;; any later version.

;; sgeps.el is distributed in the hope that it will be useful,
;; but WITHOUT ANY WARRANTY; without even the implied warranty of
;; MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
;; GNU General Public License for more details.

;; You should have received a copy of the GNU General Public License
;; along with GNU Emacs; see the file COPYING.  If not, write to
;; the Free Software Foundation, Inc., 59 Temple Place - Suite 330,
;; Boston, MA 02111-1307, USA.

;;; Commentary:

;; The latest version of sgeps.el can be found at:
;; FIXME

;; Usage:
;; put the following in your .emacs:
;; (require 'sgeps)
;; Then run M-x sgeps
;; - if the password database file does not yet exist it will be created now
;; - otherwise a list of nicknames for your stored passwords is shown

;; Important commands:
;; a: Add a new entry to the sgeps database (see: sgeps-primary-database)

;; U: copy the user name for the entry at point
;; P: copy the password for the entry at point
;; B: copy the user name and then the password for the entry at point

;; s u: First select an entry via ido, then perform the action as described above
;; s p: "
;; s b: "

;; Note: If ido does not work, try to initialize it like this:
;; (when (require 'ido "ido" t)
;;   (ido-mode 'buffer))

;; It is also possible to feed passwords from the sgeps database
;; when emacs asks for a password. This is done by advising the read-password function
;; See the documentation for the variable sgeps-feed-read-passwd-rules for details

;; I am very interested in feedback about the usability and about
;; security concerns for this package

;;; History:
;;

;;; Code:

(defvar sgeps-primary-database "~/.sgeps.dat" "The primary database used for sgeps")

(when (fboundp 'defvaralias)
  (defvaralias 'sgeps-database 'sgeps-primary-database)) ;; compatibility alias

(defvar sgeps-use-ido-completion
  (fboundp 'ido-completing-read) "Whether to use ido completion")

(defvar sgeps-keep-passwd nil "Whether to keep the passwd cached

When nil, don't cache the passwd
When a number: cache the passwd for the given number of seconds
Otherwise cache the passwd for ever")

(defvar sgeps-use-long-listing nil "Display comments for the sgeps entries.
This means that sgeps -l is used to get the database entries.")

(defvar sgeps-feed-read-passwd-rules nil
  "An alist that allows to feed read-passwd calls with passwords from sgeps.

 Some examples for sgeps-feed-read-passwd-rules
 ((\"caller1\" . \"bmk-name\")    ;; Use bmk-name
  (\"caller2\" . nil)             ;; call read-passwd, don't use sgeps
  (\"caller3\" . some-function)   ;; call function with two parameters
                                  ;; (the caller and the prompt, for an example see:
                                  ;; `sgeps-read-passwd-select-bookmark-callback'
  (t . some-function))            ;; matches always and calls the some-function

Use M-x `sgeps-identify-next-read-passwd-caller' to find out the needed caller functions above.
")

(defvar sgeps-verbose-read-passwd-advice t
  "Whether the read-passwd advice should display the caller in the *Messages* buffer")

;; internal variables
(defvar sgeps-password-prompt-regexp
  "[Pp]ass\\(word\\|phrase\\).*:\\s *\\'"
  "*Regexp matching prompts for passwords for sgeps.")

(defvar sgeps-number-of-passwd-retrys nil)

(defvar sgeps-keep-passwd-timer nil)
(defvar sgeps-cached-passwd nil)

;; taken from DVC.el
(defsubst sgeps-face-add (str face &optional keymap menu help)
  "Add to string STR the face FACE.
Optionally, also add the text properties KEYMAP, MENU and HELP.

If KEYMAP is a symbol, (symbol-value KEYMAP) is used
as a keymap; and `substitute-command-keys' result
against (format \"\\{%s}\" (symbol-name keymap)) is appended to HELP.

If HELP is nil and if MENU is non nil, the MENU title is used as HELP."
  (let* ((strcpy (copy-sequence str))
         (key-help (when (symbolp keymap)
                     (substitute-command-keys (format "\\{%s}" (symbol-name keymap)))))
         (prefix-help (if help help (when (and menu (stringp (cadr menu))) (cadr menu))))
         (long-help (if key-help
                        (if prefix-help (concat prefix-help "\n"
                                                "================" "\n"
                                                key-help) key-help)
                      help))
         (keymap (if (symbolp keymap) (symbol-value keymap) keymap)))
    (add-text-properties 0 (length strcpy)
                         `(face ,face
                                font-lock-face ,face
                                ,@(when keymap
                                    `(mouse-face highlight
                                                 keymap ,keymap
                                                 help-echo ,long-help))
                                ,@(when menu
                                    `(,sgeps-cmenu ,menu))
                                )
                         strcpy)
    strcpy))

(defun sgeps-clear-passwd-cache ()
  "Clear the cached passwd in `sgeps-cached-passwd'."
  (interactive)
  (when (interactive-p)
    (message (if sgeps-cached-passwd "Cleared the cached sgeps password" "sgeps password not cached")))
  (setq sgeps-cached-passwd nil))

(defun sgeps-read-passwd (prompt)
  (when sgeps-cached-passwd
    (message "sgeps: Using cached passwd"))
  (let ((passwd (or sgeps-cached-passwd (read-passwd prompt))))
    (when sgeps-keep-passwd
      (setq sgeps-cached-passwd passwd)
      (when (numberp sgeps-keep-passwd)
        (when (timerp sgeps-keep-passwd-timer)
          (cancel-timer sgeps-keep-passwd-timer))
        (setq sgeps-keep-passwd-timer (run-with-timer sgeps-keep-passwd nil 'sgeps-clear-passwd-cache))))
    passwd))

(defun sgeps-process-filter (proc string)
  (with-current-buffer (process-buffer proc)
    (if (string-match sgeps-password-prompt-regexp string)
        (progn (string-match "^\\([^\n]+\\)\n*\\'" string)
               ;;(message "pwd prompt: '%s'" string)
               (setq sgeps-number-of-passwd-retrys (+ sgeps-number-of-passwd-retrys 1))
               (when (> sgeps-number-of-passwd-retrys 1)
                 (sgeps-clear-passwd-cache))
               (if (<= sgeps-number-of-passwd-retrys 3)
                   (let ((passwd (sgeps-read-passwd (match-string 1 string))))
                     (process-send-string proc (concat passwd "\n")))
                 (kill-process proc)
                 (sit-for 0.3)
                 (message "Entered a wrong password 3 times - sgeps aborted.")))
      (insert string)
      (cond ((member sgeps-running-command '(copy-passwd copy-user-and-passwd))
             (dolist (line (split-string string "\n"))
               (when (string-match "\\(You are ready to paste\\|Sending \\(username\\|password\\) for\\)" line)
                 (message (format "sgeps: %s" line)))))
            ((eq sgeps-running-command 'add)
                                        ;(message "  sgeps-process-filter: %s" string)
             (dolist (line (split-string string "\n"))
               (when (string-match "^\\(group \\[<none>\\]\\|username\\|notes\\): " line)
                 (let ((answer (read-string (concat "sgeps add " line))))
                   (process-send-string proc (concat answer "\n"))))
               (when (string-match "Generate random password\\? \\[y\\]" line)
                 (process-send-string proc "y"))
               (when (string-match "^type .+ length .+ bits of entropy" line)
                 (let ((answer (read-char-exclusive (concat "sgeps password: " line))))
                   (process-send-string proc (char-to-string answer))))))
            ((eq sgeps-running-command 'edit)
             ;;(message "  sgeps-process-filter 'edit: %s" string)
             (dolist (line (split-string string "\n"))
               ;; name: [hurz]
               (when (string-match "^\\(name\\|group\\|username\\): \\[\\(.*\\)\\]" line)
                 (let ((answer (read-string line (match-string 2 line))))
                   (process-send-string proc (concat answer "\n"))))
               (when (string-match "^change password" line)
                 (process-send-string proc (if (y-or-n-p "Change password ") "y" "n")))
               (when (string-match "new password: .return for random." line)
                 (process-send-string proc (concat (read-passwd (concat line ": ")) "\n")))
               (when (string-match "^notes: " line)
                 (process-send-string proc
                                      (let ((notes (read-string "Notes: "
                                                                (with-current-buffer "*sgeps-list*" (nth 2 (sgeps-list-line-info))))))
                                        (concat notes "\n"))))
               (when (string-match "^Confirm changing .+ " line)
                 (process-send-string proc "y")))
             )))))

(defun sgeps-run (cmd &rest args)
  (with-current-buffer (get-buffer-create "*sgeps*")
    (delete-region (point-min) (point-max)))
  (let ((process (apply 'start-process "sgeps" "*sgeps*" "sgeps" args)))
    (setq sgeps-running-command cmd)
    (setq sgeps-number-of-passwd-retrys 0)
    (set-process-filter process 'sgeps-process-filter)
    (set-process-sentinel process 'sgeps-process-sentinel)))

(defun sgeps-process-sentinel (process event)
  (save-excursion
    (set-buffer (process-buffer process))
    (cond ((string= event "finished\n")
           (cond ((eq sgeps-running-command 'createdb)
                  (message "Created sgeps database %s" (sgeps-current-database-name)))
                 ((eq sgeps-running-command 'list)
                  (sgeps-list-passwords))
                 ((eq sgeps-running-command 'copy-passwd)
                  );; do nothing here
                 ((eq sgeps-running-command 'copy-user-and-passwd)
                  );; do nothing here
                 ((eq sgeps-running-command 'delete)
                  (message "sgeps delete finished"))
                 ((eq sgeps-running-command 'extract)
                  );; do nothing here
                 (t
                  (message "sgeps process finished")))
           (setq sgeps-running-command nil))
          ((string= event "killed\n")
           (message "sgeps process killed")
           (setq sgeps-running-command nil))
          ((string= event "terminated\n")
           (message "sgeps process terminated")
           (setq sgeps-running-command nil))
          ((string-match "exited abnormally" event)
           (while (accept-process-output process 0 100))
           ;; find last error message and show it.
           (goto-char (point-max))
           (message "sgeps failed: %s" event)
           (setq sgeps-running-command nil))
          (t
           (message "sgeps process had unknown event: %s" event)))))

(defun sgeps-current-database-name ()
  (if (eq major-mode 'sgeps-list-mode)
      (save-excursion
        (end-of-line)
        (if (re-search-backward "Database \<\\(.+\\)\>" nil t)
            (match-string-no-properties 1)
          (expand-file-name sgeps-primary-database)))
    (expand-file-name sgeps-primary-database)))

(defun sgeps-completing-read (prompt choices &optional predicate require-match initial-input hist def)
  (funcall (if sgeps-use-ido-completion 'ido-completing-read 'completing-read)
           prompt choices predicate require-match initial-input hist def))

(defun sgeps-createdb ()
  "Run sgeps --createdb"
  (interactive)
  (let ((database-file-name (sgeps-current-database-name)))
    (if (file-exists-p database-file-name)
        (message "The sgeps database %s does already exist." database-file-name)
      (sgeps-run 'createdb "--createdb" "-f" database-file-name)
      (message "Created sgeps database %s" database-file-name))))

;;;###autoload
(defun sgeps (force)
  "Major mode to interact with the command line password safe sgeps.
Queries the passwords from the password safe and displays them in the buffer *sgeps-list*.
The following keys are defined:
\\{sgeps-list-mode-map}"
  (interactive "P")
  (if (and (not force)
           (not (string= (buffer-name) "*sgeps-list*"))
           (get-buffer "*sgeps-list*"))
      (pop-to-buffer "*sgeps-list*")
    (let ((database-file-name (sgeps-current-database-name)))
      (if (file-exists-p database-file-name)
          (if sgeps-use-long-listing
              (sgeps-run 'list "-l" "-f" database-file-name)
            (sgeps-run 'list "-f" database-file-name))
        (when (yes-or-no-p (format "sgeps database %s does not exist - create it? " database-file-name))
          (sgeps-createdb)
          (with-current-buffer (get-buffer "*sgeps*")
            (delete-region (point-min) (point-max)))
          (sgeps-list-passwords))))))

(defun sgeps-insert-password-entry (entry)
  (let ((start-pos (point))
        (prefix-string ""))
    (insert (sgeps-face-add (format "%s%s" prefix-string (car entry)) 'font-lock-function-name-face))
    (when (cadr entry)
      (insert (format " - %s" (cadr entry))))
    (newline)
    (when (nth 2 entry)
      (insert (format "%s  %s\n" prefix-string (nth 2 entry))))
    (setq overlay (make-overlay start-pos (point)))
    (overlay-put overlay 'sgeps entry)))

(defun sgeps-list-passwords ()
  (interactive)
  (let ((pwlist)
        (database-name (sgeps-current-database-name))
        (current-pw)
        (overlay))
    (with-current-buffer (get-buffer "*sgeps*")
      (goto-char (- (point-max) 1))
      (re-search-backward "^$")
      (forward-line 1)
      (while (< (point) (- (point-max) 2))
        (if sgeps-use-long-listing
            (progn
              (when (looking-at "^\\(.+\\)  -  \\(.+\\)")
                (add-to-list 'pwlist (list (match-string 1) (match-string 2))))
              (when (looking-at "^> \\(.+\\)")
                (setcar pwlist (append (car pwlist) (list (match-string 1))))))
          (add-to-list 'pwlist (list (buffer-substring-no-properties (line-beginning-position) (line-end-position)) nil)))
        (forward-line 1)))
    (pop-to-buffer "*sgeps-list*")
    (let ((buffer-read-only nil))
      (delete-region (point-min) (point-max))
      (unless pwlist
        (insert "Empty sgeps database."))
      ;; e contains: bmk-full-name, user-name, comment
      (dolist (e (nreverse pwlist))
        (sgeps-insert-password-entry e)))
    (goto-char (point-min))
    (sgeps-list-mode)))

(defvar sgeps-list-mode-map () "Keymap used in `sgeps-list-mode' buffers.")
(defvar sgeps-list-select-map () "Subkeymap used in `sgeps-list-mode' for select and operate commands.")

(when (not sgeps-list-mode-map)
  (setq sgeps-list-mode-map (make-sparse-keymap))
  (define-key sgeps-list-mode-map [?q] 'bury-buffer)
  (define-key sgeps-list-mode-map [?n] 'sgeps-next)
  (define-key sgeps-list-mode-map [?p] 'sgeps-previous)
  (define-key sgeps-list-mode-map [?j] 'sgeps-jump)
  (define-key sgeps-list-mode-map [?g] 'sgeps)
  (define-key sgeps-list-mode-map [?x] 'sgeps-clear-passwd-cache)
  (define-key sgeps-list-mode-map [?l] 'sgeps-toggle-use-long-listing)
  (define-key sgeps-list-mode-map [?a] 'sgeps-add-entry)
  (define-key sgeps-list-mode-map [?e] 'sgeps-edit-entry)
  (define-key sgeps-list-mode-map [(control ?d)] 'sgeps-delete-entry)
  (define-key sgeps-list-mode-map [?U] 'sgeps-copy-user-name)
  (define-key sgeps-list-mode-map [?P] 'sgeps-copy-password)
  (define-key sgeps-list-mode-map [?B] 'sgeps-copy-user-name-and-password)
  (define-key sgeps-list-mode-map [?I] 'sgeps-info-current-item))

(when (not sgeps-list-select-map)
  (setq sgeps-list-select-map (make-sparse-keymap))
  (define-key sgeps-list-select-map (kbd "u") 'sgeps-select-and-copy-user-name)
  (define-key sgeps-list-select-map (kbd "p") 'sgeps-select-and-copy-password)
  (define-key sgeps-list-select-map (kbd "b") 'sgeps-select-and-copy-user-name-and-password)
  (define-key sgeps-list-mode-map (kbd "s") sgeps-list-select-map))

(easy-menu-define sgeps-mode-menu sgeps-list-mode-map
"`sgeps-list-mode' menu"
                  '("Sgeps"
                    ["Copy user name, then password" sgeps-copy-user-name-and-password t]
                    ["Copy user name" sgeps-copy-user-name t]
                    ["Copy password" sgeps-copy-password t]
                    ["Add new entry" sgeps-add-entry t]
                    ["Edit entry" sgeps-edit-entry t]
                    ["Delete entry" sgeps-delete-entry t]
                    ["Show comment" sgeps-info-current-item t]
                    "--"
                    ["Jump to a bookmark" sgeps-jump t]
                    ["Clear cached passwd" sgeps-clear-passwd-cache t]
                    ))

(defun sgeps-list-mode ()
  "Major Mode to entries from sgeps."
  (interactive)
  (kill-all-local-variables)
  (toggle-read-only 1)
  (when (fboundp 'hl-line-mode)
    (hl-line-mode 1))
  (use-local-map sgeps-list-mode-map)
  (setq major-mode 'sgeps-list-mode)
  (setq mode-name "sgeps-list"))

(defun sgeps-overlay-at-point ()
  (let ((overlay-list nil))
    (dolist (overlay (overlays-at (point)))
      (when (overlay-get overlay 'sgeps)
        (add-to-list 'overlay-list overlay)))
    (car (delete nil overlay-list))))

(defun sgeps-list-line-info ()
  (let ((overlay (sgeps-overlay-at-point)))
    (when overlay
      (overlay-get overlay 'sgeps))))

(defun sgeps-next ()
  (interactive)
  (let ((next (next-overlay-change (point))))
    (when (< next (point-max))
      (goto-char next)
      (beginning-of-line-text)
      t)))

(defun sgeps-previous ()
  (interactive)
  (beginning-of-line)
  (goto-char (previous-overlay-change (point)))
  (beginning-of-line-text))

(defun sgeps-copy-user-name ()
  (interactive)
  (let ((info (sgeps-list-line-info)))
    (sgeps-run 'copy-passwd "-u" "-f" (sgeps-current-database-name) (car info))))

(defun sgeps-copy-password ()
  (interactive)
  (let ((info (sgeps-list-line-info)))
    (sgeps-run 'copy-passwd "-p" "-f" (sgeps-current-database-name) (car info))))

(defun sgeps-copy-user-name-and-password ()
  (interactive)
  (let ((info (sgeps-list-line-info)))
    (sgeps-run 'copy-user-and-passwd "-u" "-p" "-f" (sgeps-current-database-name) (car info))))

;;;###autoload
(defun sgeps-add-entry (name)
  (interactive "ssgeps add bookmark name: ")
  (sgeps-run 'add "-f" (sgeps-current-database-name) "--add" name))

(defun sgeps-edit-entry ()
  (interactive)
  (let ((info (sgeps-list-line-info)))
    (sgeps-run 'edit "-f" (sgeps-current-database-name) "--edit" (car info))))

(defun sgeps-delete-entry ()
  (interactive)
  (let ((info (sgeps-list-line-info)))
    (when (yes-or-no-p (format "Delete sgeps entry for %s? " (car info)))
      (sgeps-run 'delete "-f" (sgeps-current-database-name) "--delete" (car info)))))

(defun sgeps-toggle-use-long-listing ()
  "Toggle listing of the comments for the sgeps database entries."
  (interactive)
  (setq sgeps-use-long-listing (not sgeps-use-long-listing))
  (sgeps t))

(defun sgeps-select-bookmark-name (prompt)
  (save-excursion
    (unless (get-buffer "*sgeps-list*")
      (sgeps nil))
    (with-current-buffer "*sgeps-list*"
      (let ((continue t)
            (names))
        (save-excursion
          (goto-char (point-min))
          (while continue
            (add-to-list 'names (car (sgeps-list-line-info)))
            (setq continue (sgeps-next)))
          (sgeps-completing-read prompt (delete nil (nreverse names))))))))

(defun sgeps-jump()
  "Jump to a bookmark location."
  (interactive)
  (let ((continue t)
        (dest (sgeps-select-bookmark-name "Select: ")))
    (goto-char (point-min))
    (while continue
      (setq continue (not (string= (car (sgeps-list-line-info)) dest)))
      (when continue
        (sgeps-next)))))

(defun sgeps-select-and-copy-password ()
  (interactive)
  (sgeps-jump)
  (sgeps-copy-password))

(defun sgeps-select-and-copy-user-name ()
  (interactive)
  (sgeps-jump)
  (sgeps-copy-user-name))

(defun sgeps-select-and-copy-user-name-and-password ()
  (interactive)
  (sgeps-jump)
  (sgeps-copy-user-name-and-password))

(defun sgeps-bmk-name-split (bmk-full-name)
  "Splits a full sgeps bookmark name in its group and name part."
  (let ((parts (split-string bmk-full-name "\\."))
        (bmk-group-name)
        (bmk-name))
    (cond ((= (length parts) 1)
           (setq bmk-name (car parts)))
          ((= (length parts) 2)
           (setq bmk-group-name (car parts))
           (setq bmk-name (cadr parts)))
          (t
           (setq bmk-group-name (car parts))
           (setq bmk-name (mapconcat 'identity (cdr parts) "."))))
    (list bmk-group-name bmk-name)))

;; bmk-group bmk-name login passwd notes
(defun sgeps-info-list (bmk-full-name &optional get-user-name get-passwd get-notes)
  (save-excursion
    (let ((args '(extract))
          (bmk-group-name)
          (bmk-name))
      (when get-user-name
        (add-to-list 'args "-u" t))
      (when get-passwd
        (add-to-list 'args "-p" t))
      (when get-notes
        (add-to-list 'args "-l" t))
      (setq args (append args (list "-E" "-f" (sgeps-current-database-name) bmk-full-name)))
      (apply 'sgeps-run args)
      (while sgeps-running-command
        (sit-for 0.1))
      (setq bmk-group-name (car (sgeps-bmk-name-split bmk-full-name)))
      (setq bmk-name (cadr (sgeps-bmk-name-split bmk-full-name)))
      (let ((username)
            (passwd)
            (notes))
        (with-current-buffer "*sgeps*"
          (goto-char (point-min))
          (when (re-search-forward "^username for .+: " nil t)
            (setq username (buffer-substring (point) (line-end-position))))
          (when (re-search-forward "^password for .+: " nil t)
            (setq passwd (buffer-substring (point) (line-end-position))))
          (when (re-search-forward "^> " nil t)
            (setq notes (buffer-substring (point) (line-end-position)))))
        (kill-buffer "*sgeps*")
        ;;(message "bmk-group: %s bmk-name: %s username: %s passwd: %s notes: %s" bmk-group-name bmk-name username passwd notes)
        (list bmk-group-name bmk-name username passwd notes)))))
;;sgeps -E -u -p -l my-entry
;;Going to print login and password to stdout
;;WARNING: sgeps unable to use secure ram (need to be setuid root)
;;Enter passphrase for /home/srei/.sgeps.dat:
;;username for my-entry: user
;;password for my-entry: my-secret-pwd
;;> my funny comments

(defun sgeps-info-current-item ()
  (interactive)
  (let* ((comment (nth 4 (sgeps-info-list (car (sgeps-list-line-info)) nil nil t)))
         (line-info (sgeps-list-line-info))
         (overlay (sgeps-overlay-at-point))
         (o-start (overlay-start overlay))
         (o-end (overlay-end overlay)))
    (message (format "Comment: %s" (or comment "<None>")))
    (if (< (length line-info) 3)
        (add-to-list 'line-info comment t)
      (setcar (nthcdr 2 line-info) comment))
    (let ((buffer-read-only nil))
      (delete-overlay overlay)
      (delete-region o-start (- o-end 1))
      (sgeps-insert-password-entry line-info)
      (delete-char 1)
      (goto-char o-start))))

;;(defun sgeps-passwd-current-item ()
;;  (interactive)
;;  (let ((passwd (nth 3 (sgeps-info-list (car (sgeps-list-line-info)) nil t nil))))
;;    (message (format "Passwd: %s" passwd))))

(provide 'sgeps)

;;; sgeps.el ends here
