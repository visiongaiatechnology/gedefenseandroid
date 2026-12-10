package de.visiongaia.gedefense.mobile

import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import android.widget.Toast

internal fun TitanActivity.sectionCard(icon: VgtIcon, accent: Int, title: String, views: List<View>): View = LinearLayout(this).apply {
    orientation = LinearLayout.VERTICAL
    background = GeDefenseUi.glassPanelBackground(this@sectionCard, accent = accent, radius = 22)
    setPadding(dp(20), dp(20), dp(20), dp(20))
    addView(LinearLayout(this@sectionCard).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        addView(VgtUiComponents.iconWell(this@sectionCard, icon, accent, 36), LinearLayout.LayoutParams(dp(36), dp(36)))
        addView(GeDefenseUi.textView(this@sectionCard, title, 12.2f, GeDefenseUi.goldSoft, bold = true).apply {
            letterSpacing = 0.11f
            setAllCaps(true)
        }, LinearLayout.LayoutParams(0, -2, 1f).apply { marginStart = dp(12) })
    })
    views.forEachIndexed { index, view ->
        if (view.visibility != View.GONE) addView(view, LinearLayout.LayoutParams(-1, -2).apply { topMargin = if (index == 0) dp(15) else dp(13) })
    }
}

internal fun TitanActivity.gap(dpValue: Int) = rootLayout.addView(View(this).apply { layoutParams = LinearLayout.LayoutParams(1, dp(dpValue)) })

internal fun TitanActivity.dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

internal fun TitanActivity.toast(res: Int) = Toast.makeText(this, getString(res), Toast.LENGTH_LONG).show()
