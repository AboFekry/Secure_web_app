const express = require('express');
const router = express.Router();
const xss = require('xss');
const { body, validationResult } = require('express-validator');
const { dbGet, dbAll, dbRun } = require('../db/database');
const { requireAuth } = require('../middleware/auth');

router.use(requireAuth);

router.get('/', async (req, res) => {
  try {
    const notes = await dbAll('SELECT * FROM notes WHERE user_id = ? ORDER BY created_at DESC', [req.session.userId]);
    res.json({ success: true, notes });
  } catch (err) { res.status(500).json({ success: false, message: 'Failed to fetch notes' }); }
});

router.post('/', [
  body('title').trim().isLength({ min: 1, max: 100 }).withMessage('Title must be 1-100 characters'),
  body('content').trim().isLength({ min: 1, max: 5000 }).withMessage('Content must be 1-5000 characters')
], async (req, res) => {
  try {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ success: false, message: errors.array()[0].msg });

    const title = xss(req.body.title.trim());
    const content = xss(req.body.content.trim());

    const result = await dbRun('INSERT INTO notes (user_id, title, content) VALUES (?, ?, ?)', [req.session.userId, title, content]);
    const newNote = await dbGet('SELECT * FROM notes WHERE id = ?', [result.lastID]);
    res.status(201).json({ success: true, note: newNote });
  } catch (err) { res.status(500).json({ success: false, message: 'Failed to create note' }); }
});

router.put('/:id', [
  body('title').trim().isLength({ min: 1, max: 100 }).withMessage('Title required'),
  body('content').trim().isLength({ min: 1 }).withMessage('Content required')
], async (req, res) => {
  try {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ success: false, message: errors.array()[0].msg });

    const title = xss(req.body.title.trim());
    const content = xss(req.body.content.trim());
    const noteId = parseInt(req.params.id);

    const note = await dbGet('SELECT id FROM notes WHERE id = ? AND user_id = ?', [noteId, req.session.userId]);
    if (!note) return res.status(403).json({ success: false, message: 'Note not found or access denied' });

    await dbRun('UPDATE notes SET title = ?, content = ? WHERE id = ? AND user_id = ?', [title, content, noteId, req.session.userId]);
    const updated = await dbGet('SELECT * FROM notes WHERE id = ?', [noteId]);
    res.json({ success: true, note: updated });
  } catch (err) { res.status(500).json({ success: false, message: 'Failed to update note' }); }
});

router.delete('/:id', async (req, res) => {
  try {
    const noteId = parseInt(req.params.id);
    const note = await dbGet('SELECT id FROM notes WHERE id = ? AND user_id = ?', [noteId, req.session.userId]);
    if (!note) return res.status(403).json({ success: false, message: 'Note not found or access denied' });
    await dbRun('DELETE FROM notes WHERE id = ? AND user_id = ?', [noteId, req.session.userId]);
    res.json({ success: true, message: 'Note deleted' });
  } catch (err) { res.status(500).json({ success: false, message: 'Failed to delete note' }); }
});

module.exports = router;
