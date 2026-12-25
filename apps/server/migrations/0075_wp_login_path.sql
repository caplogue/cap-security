-- #3532 the sign-in address the site changed to (capsec-wp login_slug): "/my-login/" or "/?my-login". NULL = /wp-login.php.
-- Sent by the plugin with the daily status (and at activation); the server fetches that page for the login skeleton.
ALTER TABLE wp_site ADD COLUMN login_path TEXT;
