def upgrade(cursor):
    # Keep the v014 trigger's attribution, owner and privileges. Only
    # future edits get the actual edit time rather than the transaction's
    # start time. Existing history rows are left as recorded.
    cursor.execute("""
        CREATE OR REPLACE FUNCTION public.save_visit_note_history()
        RETURNS trigger
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, pg_temp
        AS $$
        DECLARE
            actor_user_id INT;
        BEGIN
            IF NEW.content IS DISTINCT FROM OLD.content THEN
                actor_user_id := NULLIF(
                    current_setting('carelog.actor_user_id', true),
                    ''
                )::INT;

                IF actor_user_id IS NULL THEN
                    RAISE EXCEPTION
                        'The editor of a visit note must be given in carelog.actor_user_id'
                        USING ERRCODE = 'not_null_violation';
                END IF;

                PERFORM set_config('carelog.actor_user_id', '', true);

                NEW.updated_at := clock_timestamp() AT TIME ZONE 'UTC';
                NEW.updated_by_user_id := actor_user_id;

                INSERT INTO public.visit_note_history
                    (note_id, old_content, new_content, edited_at, edited_by_user_id)
                VALUES
                    (OLD.id, OLD.content, NEW.content, NEW.updated_at, actor_user_id);
            ELSE
                NEW.updated_by_user_id := OLD.updated_by_user_id;
            END IF;

            RETURN NEW;
        END;
        $$
    """)
