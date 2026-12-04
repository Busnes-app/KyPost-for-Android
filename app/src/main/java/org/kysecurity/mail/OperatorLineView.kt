package org.kysecurity.mail

import android.content.Context
import android.text.TextPaint
import android.util.AttributeSet
import android.util.TypedValue
import androidx.appcompat.widget.AppCompatTextView

/**
 * The operator line: one line at the largest size from 12sp down to 8sp that fits. When even 8sp
 * overflows (a narrow screen with a large system font), it wraps at 8sp. Sized to its content, so
 * it is never clipped or ellipsized. KyAuth, KyDrive and KyMessages size theirs the same way.
 */
class OperatorLineView @JvmOverloads constructor(context: Context, attrs: AttributeSet? = null) :
    AppCompatTextView(context, attrs) {

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        if (MeasureSpec.getMode(widthMeasureSpec) != MeasureSpec.UNSPECIFIED) {
            val width = MeasureSpec.getSize(widthMeasureSpec) - compoundPaddingLeft - compoundPaddingRight
            val probe = TextPaint(paint)
            var size = MAX_SP
            while (size > MIN_SP) {
                probe.textSize = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, size, resources.displayMetrics)
                if (probe.measureText(text, 0, text.length) <= width) break
                size -= STEP_SP
            }
            setTextSize(TypedValue.COMPLEX_UNIT_SP, size)
        }
        super.onMeasure(widthMeasureSpec, heightMeasureSpec)
    }

    companion object {
        const val MAX_SP = 12f
        const val MIN_SP = 8f
        private const val STEP_SP = 0.5f
    }
}
