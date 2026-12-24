# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def remove(params)
    ActiveRecord::Base.connection.execute("DELETE FROM carts WHERE id = " + params[:id])
  end
end
