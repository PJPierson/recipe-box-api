Protection	Request (who / what)	Expected	Observed	Conclusion

Password storage	Inspect users.password\_hash	Hash	Hash	PASS

Auth: missing token	GET /recipes no header	401	401	PASS

Auth: invalid token	GET /recipes with tampered token	401	401	PASS

Auth: valid token	GET /recipes as user\_a	200	200	PASS

Ownership	DELETE /recipes/8 as user\_a	403	403	PASS

Ownership (owner)	DELETE /recipes/8 as paul	2xx/204	204	PASS

Admin-only	GET /admin/users as paul	200	200	PASS

Admin-only (non-admin blocked)	GET /admin/users as user\_a	403	403	PASS

