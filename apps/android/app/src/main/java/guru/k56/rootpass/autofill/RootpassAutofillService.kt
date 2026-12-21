package guru.k56.rootpass.autofill

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.view.View
import android.widget.RemoteViews
import guru.k56.rootpass.Items
import guru.k56.rootpass.R
import guru.k56.rootpass.Vault

/**
 * The Android Autofill Service ([CLI-5], [CLI-9]). It never puts a secret in a fill response: every suggestion is an
 * authenticated dataset, so values leave rootpass only after the user taps a suggestion, through [AutofillActivity],
 * which checks the match again and unlocks first if needed. While unlocked it offers, by title: logins that match a
 * trusted browser's page origin or an app's verified websites, and cards and identities for card and address fields on
 * a trusted browser's https page. "Choose in rootpass" opens the picker, which names the receiving app; in an app it
 * is the only way to a card or identity (review A4).
 */
class RootpassAutofillService : AutofillService() {
    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        Vault.init(this)
        Vault.lockIfIdle()
        val structure = request.fillContexts.lastOrNull()?.structure
        val target = structure?.let { parse(it) { pkg -> installedSigners(this, pkg) } }
        if (target == null || target.packageName == packageName || target.ids.isEmpty()) {
            callback.onSuccess(null)
            return
        }
        val response = FillResponse.Builder()
        var n = 0
        // An app's logins are offered by match only for websites bound to it by Digital Asset Links (AR-P15); an
        // unknown app is checked in the background, for its next request. A browser's own bindings never count: its
        // page is the only address it fills.
        val appOrigins = if (target.webOrigin != null || target.browser) emptyList() else AssetLinks.cached(Vault.db, this, target.packageName) ?: run {
            val pkg = target.packageName
            // A failure here must not end the process (that locks the vault): the next request tries again.
            Thread { runCatching { AssetLinks.verify(Vault.db, applicationContext, pkg) } }.start()
            emptyList()
        }
        // A screen whose only login field is a one-time code is offered logins with a TOTP key, labelled as a code
        // ([TOT-2]); the code itself is made only after the tap, like every other value.
        val codeOnly = target.fields.keys.filter { it.type == "login" } == listOf(Kind.OTP)
        if (Vault.unlocked) {
            for (type in target.suggested) {
                // [CLI-15] 1: from every open store; a dataset names its item by store id and item id.
                val offered = Vault.allItems.filterValues { it.optString("type") == type }
                    .filterValues {
                        type != "login" || Items.fillsOrigin(it, target.webOrigin) || appOrigins.any { o -> Items.fillsOrigin(it, o) }
                    }
                    .filterValues { type != "login" || !codeOnly || Items.fields(it).optString("totp").isNotEmpty() }
                    .entries.sortedWith { a, b -> Items.order.compare(a.value, b.value) }.take(5)
                for ((id, item) in offered) {
                    val sub = if (type == "login" && codeOnly) {
                        listOf(getString(R.string.autofill_code), AutofillActivity.subtitle(item)).filter { it.isNotEmpty() }.joinToString(" · ")
                    } else {
                        AutofillActivity.subtitle(item)
                    }
                    response.addDataset(dataset(this, target, type, presentation(Items.title(item), sub), id, n++))
                }
            }
        }
        // The last row says what it does: unlock first, or open Rootpass to pick any other item for this page or app.
        val where = target.webOrigin?.substringAfter("://") ?: target.packageName
        val last = if (Vault.unlocked) {
            presentation(getString(R.string.autofill_choose), getString(R.string.autofill_choose_sub, where))
        } else {
            presentation(getString(R.string.autofill_unlock), getString(R.string.autofill_unlock_sub, where))
        }
        response.addDataset(dataset(this, target, null, last, null, n))
        // Offer to save a login typed into a form with a password field ([CLI-9]). The system asks first; rootpass's
        // own screen then shows what would be saved.
        target.fields[Kind.PASSWORD]?.let { pw ->
            val save = SaveInfo.Builder(SaveInfo.SAVE_DATA_TYPE_PASSWORD or SaveInfo.SAVE_DATA_TYPE_USERNAME, arrayOf(pw))
                .setFlags(SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE)
            target.fields[Kind.USERNAME]?.let { save.setOptionalIds(arrayOf(it)) }
            response.setSaveInfo(save.build())
        }
        callback.onSuccess(response.build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        Vault.init(this)
        var captured = Save.capture(request.fillContexts.map { it.structure }) { pkg -> installedSigners(this, pkg) }
        // An app bound to exactly one website by Digital Asset Links saves its login with that address.
        if (captured != null && captured.origin == null) {
            val bound = AssetLinks.cached(Vault.db, this, captured.packageName).orEmpty()
            if (bound.size == 1) captured = Captured(captured.packageName, bound[0], captured.username, captured.password)
        }
        if (captured == null || captured.packageName == packageName) {
            callback.onSuccess()
            return
        }
        // The values stay in this process; the screen gets only a token ([IMP-1]).
        val intent = Intent(this, SaveActivity::class.java)
            .putExtra(SaveActivity.EXTRA_TOKEN, Save.hold(captured))
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val pi = PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        callback.onSuccess(pi.intentSender)
    }

    private fun presentation(title: String, sub: String): RemoteViews =
        RemoteViews(packageName, R.layout.autofill_item).apply {
            setTextViewText(R.id.title, title)
            setTextViewText(R.id.sub, sub)
            setViewVisibility(R.id.sub, if (sub.isEmpty()) View.GONE else View.VISIBLE)
        }

    companion object {
        /**
         * A dataset without values that opens [AutofillActivity] for `item` of `type` (or the picker when null). It
         * covers the fields of that type, or every field for the picker.
         */
        @Suppress("DEPRECATION")
        fun dataset(context: Context, target: Target, type: String?, view: RemoteViews, item: String?, n: Int): Dataset {
            val intent = Intent(context, AutofillActivity::class.java)
                .putExtra(AutofillActivity.EXTRA_TARGET_PACKAGE, target.packageName)
                .putExtra(AutofillActivity.EXTRA_ORIGIN, target.webOrigin)
                .putExtra(AutofillActivity.EXTRA_BROWSER, target.browser)
                .putExtra(AutofillActivity.EXTRA_KINDS, target.fields.keys.map { it.name }.toTypedArray())
                .putParcelableArrayListExtra(AutofillActivity.EXTRA_IDS, ArrayList(target.fields.values))
                .putExtra(AutofillActivity.EXTRA_ITEM, item)
            val pi = PendingIntent.getActivity(
                context,
                n + 1,
                intent,
                PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_MUTABLE,
            )
            val b = Dataset.Builder(view)
            for (id in if (type == null) target.ids else target.idsFor(type)) b.setValue(id, null)
            b.setAuthentication(pi.intentSender)
            return b.build()
        }
    }
}
