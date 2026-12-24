# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def remove(params)
    Cart.where(id: params[:id]).delete_all
  end
end
