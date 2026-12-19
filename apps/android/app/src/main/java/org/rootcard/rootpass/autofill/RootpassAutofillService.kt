package org.rootcard.rootpass.autofill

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
import android.service.autofill.SaveRequest
import android.widget.RemoteViews
import org.rootcard.rootpass.Items
import org.rootcard.rootpass.R
import org.rootcard.rootpass.Vault

/**
 * The Android Autofill Service ([CLI-5], [CLI-9]). It never puts a secret in a fill response: every suggestion is an
 * authenticated dataset, so values leave rootpass only after the user taps a suggestion, through [AutofillActivity],
 * which checks the match again and unlocks first if needed. While unlocked it offers, by title: logins that match a
 * trusted browser's page origin, and cards and identities for card and address fields. "Choose in rootpass" opens the
 * picker.
 */
class RootpassAutofillService : AutofillService() {
    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        Vault.init(this)
        val structure = request.fillContexts.lastOrNull()?.structure
        val target = structure?.let { parse(it) { pkg -> installedSigners(this, pkg) } }
        if (target == null || target.packageName == packageName || target.ids.isEmpty()) {
            callback.onSuccess(null)
            return
        }
        val response = FillResponse.Builder()
        var n = 0
        if (Vault.unlocked) {
            for (type in target.types) {
                val offered = Vault.items.filterValues { it.optString("type") == type }
                    .filterValues { type != "login" || Items.fillsOrigin(it, target.webOrigin) }
                    .entries.sortedWith { a, b -> Items.order.compare(a.value, b.value) }.take(5)
                for ((id, item) in offered) {
                    response.addDataset(dataset(this, target, type, presentation(Items.title(item), AutofillActivity.subtitle(item)), id, n++))
                }
            }
        }
        val label = if (Vault.unlocked) getString(R.string.autofill_choose) else getString(R.string.autofill_unlock)
        response.addDataset(dataset(this, target, null, presentation(label, target.webOrigin ?: target.packageName), null, n))
        callback.onSuccess(response.build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        // Saving a login from a form is not offered yet (docs/PLAN.md); no SaveInfo is ever set.
        callback.onSuccess()
    }

    private fun presentation(title: String, sub: String): RemoteViews =
        RemoteViews(packageName, R.layout.autofill_item).apply {
            setTextViewText(R.id.title, title)
            setTextViewText(R.id.sub, sub)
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
